use crate::isolation::{IsolationError, base64_encode};
use aho_corasick::AhoCorasick;
use ci_router_protocol::wire::WorkerToBroker;
use std::collections::BTreeSet;
use std::fmt;

const MASK: &str = "***";
/// `*` is not allowed in Windows file names.
const PATH_MASK: &str = "___";
/// Shorter fragments would mask ordinary words and digits all over the log.
const MIN_PATTERN_BYTES: usize = 4;
/// Line widths used by `base64` and OpenSSL when they wrap output.
const BASE64_WRAP_WIDTHS: [usize; 2] = [76, 64];

/// Removes secret values, and their common encodings, from everything a job sends out.
///
/// Logs are streamed line by line, so each line of a multi-line secret is its own pattern.
#[derive(Default)]
pub struct SecretMasker {
    automaton: Option<AhoCorasick>,
    max_pattern_len: usize,
}

impl fmt::Debug for SecretMasker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMasker([redacted])")
    }
}

impl SecretMasker {
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<Self, IsolationError> {
        let mut patterns = BTreeSet::new();
        for value in values {
            add_patterns(value, &mut patterns);
        }
        patterns.retain(|p| p.len() >= MIN_PATTERN_BYTES);
        if patterns.is_empty() {
            return Ok(Self::default());
        }
        let max_pattern_len = patterns.iter().map(String::len).max().unwrap_or(0);
        AhoCorasick::new(&patterns)
            .map(|automaton| Self {
                automaton: Some(automaton),
                max_pattern_len,
            })
            .map_err(|err| IsolationError::SecretMasking(err.to_string()))
    }

    #[must_use]
    pub(crate) fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// Masks `raw` before a line-length truncation cut so a secret straddling the truncation
    /// boundary cannot be sliced in half and leaked unmasked.
    ///
    /// When `discarded_tail` is true (bytes after `raw` were dropped), only the prefix that has
    /// at least `max_pattern_len` plain (non-control) lookahead bytes remaining inside `raw` is
    /// emitted, guaranteeing no partial secret extending past `raw` can survive.
    #[must_use]
    pub(crate) fn mask_prefix_for_truncation(&self, raw: &[u8], discarded_tail: bool) -> Vec<u8> {
        if self.automaton.is_none() {
            return raw.to_vec();
        }
        let safe_end = if discarded_tail {
            safe_prefix_end(raw, self.max_pattern_len)
        } else {
            raw.len()
        };
        let spans = self.spans(raw);
        if spans.is_empty() {
            return raw[..safe_end].to_vec();
        }
        let mut out = Vec::with_capacity(safe_end);
        let mut copied = 0usize;
        for (start, end) in spans {
            if start >= safe_end {
                break;
            }
            if copied < start {
                out.extend_from_slice(&raw[copied..start]);
            }
            out.extend_from_slice(MASK.as_bytes());
            copied = end;
            if copied >= safe_end {
                break;
            }
        }
        if copied < safe_end {
            out.extend_from_slice(&raw[copied..safe_end]);
        }
        out
    }

    #[must_use]
    pub fn mask(&self, text: String) -> String {
        self.replace(text, |_| MASK.to_owned())
    }

    /// Masks a `/`-separated path. The separators inside a match stay, so the depth is unchanged.
    #[must_use]
    pub fn mask_path(&self, path: String) -> String {
        self.replace(path, |matched| {
            matched
                .split('/')
                .map(|part| if part.is_empty() { "" } else { PATH_MASK })
                .collect::<Vec<_>>()
                .join("/")
        })
    }

    fn replace(&self, text: String, mask: impl Fn(&str) -> String) -> String {
        let spans = self.spans(text.as_bytes());
        if spans.is_empty() {
            return text;
        }
        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        for (start, end) in spans {
            out.push_str(&text[copied..start]);
            out.push_str(&mask(&text[start..end]));
            copied = end;
        }
        out.push_str(&text[copied..]);
        out
    }

    /// Overwrites matches in place, keeping the length so file offsets stay valid.
    pub fn mask_bytes(&self, bytes: &mut [u8]) {
        for (start, end) in self.spans(bytes) {
            bytes[start..end].fill(b'*');
        }
    }

    #[must_use]
    pub fn mask_message(&self, mut msg: WorkerToBroker) -> WorkerToBroker {
        if let WorkerToBroker::LogChunk { text, .. }
        | WorkerToBroker::StepStarted { command: text, .. }
        | WorkerToBroker::JobFinished { summary: text, .. } = &mut msg
        {
            *text = self.mask(std::mem::take(text));
        }
        msg
    }

    /// Merges overlapping matches so no tail of a longer secret survives next to a masked one.
    fn spans(&self, haystack: &[u8]) -> Vec<(usize, usize)> {
        let Some(automaton) = &self.automaton else {
            return Vec::new();
        };
        let mut found: Vec<(usize, usize)> = automaton
            .find_overlapping_iter(haystack)
            .map(|m| (m.start(), m.end()))
            .collect();
        if let Some(view) = PlainView::new(haystack) {
            found.extend(automaton.find_overlapping_iter(&view.bytes).map(|m| {
                (
                    view.source_offset(m.start()),
                    view.source_offset(m.end() - 1) + 1,
                )
            }));
        }
        found.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(found.len());
        for (start, end) in found {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }
}

/// The haystack without terminal escape sequences and carriage returns. The broker removes both
/// from excerpts, which would otherwise join the halves of a secret split by a color code.
struct PlainView {
    bytes: Vec<u8>,
    /// `(offset in bytes, offset in the source)` at the start of each kept run.
    runs: Vec<(usize, usize)>,
}

impl PlainView {
    /// Returns `None` when there is nothing to remove.
    fn new(source: &[u8]) -> Option<Self> {
        let first = source.iter().position(|b| is_stripped_control(*b))?;
        let mut bytes = Vec::with_capacity(source.len());
        let mut runs = Vec::new();
        let mut kept_from = 0;
        let mut pos = first;
        while pos < source.len() {
            if !is_stripped_control(source[pos]) {
                pos += 1;
                continue;
            }
            if kept_from < pos {
                runs.push((bytes.len(), kept_from));
                bytes.extend_from_slice(&source[kept_from..pos]);
            }
            pos += control_len(&source[pos..]);
            kept_from = pos;
        }
        if kept_from < source.len() {
            runs.push((bytes.len(), kept_from));
            bytes.extend_from_slice(&source[kept_from..]);
        }
        Some(Self { bytes, runs })
    }

    fn source_offset(&self, offset: usize) -> usize {
        let run = self.runs.partition_point(|(start, _)| *start <= offset);
        let (start, source) = self.runs[run - 1];
        source + (offset - start)
    }
}

/// Returns the largest byte index `<= raw.len()` that leaves at least `min_plain_tail`
/// non-control bytes inside `raw[index..]`.
fn safe_prefix_end(raw: &[u8], min_plain_tail: usize) -> usize {
    if min_plain_tail == 0 {
        return raw.len();
    }
    match PlainView::new(raw) {
        None => raw.len().saturating_sub(min_plain_tail),
        Some(view) => {
            if view.bytes.len() <= min_plain_tail {
                0
            } else {
                view.source_offset(view.bytes.len() - min_plain_tail)
            }
        }
    }
}

/// Returns true for C0 controls (excluding `\t` and `\n`), `ESC`, `DEL`, and `\r`,
/// matching the UI's `CONTROL` stripping grammar.
fn is_stripped_control(b: u8) -> bool {
    matches!(b, 0x00..=0x08 | 0x0b..=0x1f | 0x7f)
}

/// Length of the control sequence at the start of `bytes`.
/// Mirrors the escape and control stripping grammar of the broker UI's `CONTROL` regex.
fn control_len(bytes: &[u8]) -> usize {
    let to_end = |found: Option<usize>, extra: usize| found.map_or(bytes.len(), |i| i + extra);
    match bytes {
        [0x1b, b'[', params @ ..] => {
            to_end(params.iter().position(|b| (b'@'..=b'~').contains(b)), 3)
        }
        [0x1b, b']', payload @ ..] => {
            let end = (0..payload.len())
                .find(|i| payload[*i] == 0x07 || payload[*i..].starts_with(b"\x1b\\"));
            to_end(
                end,
                if end.is_some_and(|i| payload[i] == 0x07) {
                    3
                } else {
                    4
                },
            )
        }
        [0x1b, b'(' | b')', ch, ..] if ch.is_ascii_alphanumeric() => 3,
        [0x1b, b'@'..=b'_', ..] => 2,
        _ => 1,
    }
}

fn add_patterns(value: &str, patterns: &mut BTreeSet<String>) {
    for form in BTreeSet::from([value, value.trim()]) {
        patterns.insert(form.to_owned());
        patterns.insert(json_escape(form));
        add_percent_encodings(form, patterns);
        add_base64_encodings(form.as_bytes(), patterns);
    }
    for line in value.lines().map(str::trim) {
        patterns.insert(line.to_owned());
        patterns.insert(json_escape(line));
    }
}

fn json_escape(value: &str) -> String {
    let quoted = serde_json::Value::from(value).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

fn add_percent_encodings(value: &str, patterns: &mut BTreeSet<String>) {
    let encode = |kept: &[u8]| {
        let mut out = String::with_capacity(value.len());
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || kept.contains(&b) {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    };
    // RFC 3986, `encodeURIComponent`, and HTML form encodings.
    let mut encoded = vec![
        encode(b"-_.~"),
        encode(b"-_.~!*'()"),
        encode(b"-_.*").replace("%20", "+"),
    ];
    for form in &encoded.clone() {
        encoded.push(lowercase_escapes(form));
    }
    patterns.extend(encoded);
}

fn lowercase_escapes(encoded: &str) -> String {
    let mut escape_digits = 0;
    encoded
        .chars()
        .map(|c| {
            if c == '%' {
                escape_digits = 2;
                c
            } else if escape_digits > 0 {
                escape_digits -= 1;
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

fn add_base64_encodings(value: &[u8], patterns: &mut BTreeSet<String>) {
    let padded = base64_encode(value);
    let unpadded = padded.trim_end_matches('=').to_owned();
    let mut standard = vec![padded, unpadded.clone()];
    // A secret inside a longer encoded string, such as `user:secret`, can start at any of three
    // bit alignments. Keep only the characters that do not depend on the neighbouring bytes.
    for (shift, first_stable) in [(0, 0), (1, 2), (2, 3)] {
        let mut shifted = vec![0u8; shift];
        shifted.extend_from_slice(value);
        let encoded = base64_encode(&shifted);
        let stable_end = shifted.len() * 8 / 6;
        if let Some(stable) = encoded.get(first_stable..stable_end) {
            standard.push(stable.to_owned());
        }
    }
    for width in BASE64_WRAP_WIDTHS {
        if unpadded.len() > width {
            standard.extend(
                unpadded
                    .as_bytes()
                    .chunks(width)
                    .map(|line| String::from_utf8_lossy(line).into_owned()),
            );
        }
    }
    for encoded in standard {
        patterns.insert(encoded.replace('+', "-").replace('/', "_"));
        patterns.insert(encoded);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(values: &[&str]) -> Result<SecretMasker, IsolationError> {
        SecretMasker::new(values.iter().copied())
    }

    #[test]
    fn masks_raw_base64_url_and_json_forms() -> Result<(), IsolationError> {
        let secret = "p@ss/w0rd+>>??\"~ é";
        let m = masker(&[secret])?;
        let standard = base64_encode(secret.as_bytes());
        assert!(
            standard.contains(['+', '/']),
            "must exercise URL-safe output"
        );
        for leaked in [
            secret.to_owned(),
            standard.clone(),
            standard.trim_end_matches('=').to_owned(),
            standard.replace('+', "-").replace('/', "_"),
            "p%40ss%2Fw0rd%2B%3E%3E%3F%3F%22~%20%C3%A9".to_owned(),
            "p%40ss%2fw0rd%2b%3e%3e%3f%3f%22~%20%c3%a9".to_owned(),
            "p%40ss%2Fw0rd%2B%3E%3E%3F%3F%22%7E+%C3%A9".to_owned(),
            r#"p@ss/w0rd+>>??\"~ é"#.to_owned(),
        ] {
            assert_eq!(m.mask(format!("a={leaked};b")), "a=***;b", "{leaked}");
        }
        assert_eq!(m.mask("nothing to hide é".to_owned()), "nothing to hide é");
        Ok(())
    }

    #[test]
    fn masks_secret_embedded_in_longer_base64() -> Result<(), IsolationError> {
        let secret = "s3cr3t-value-0123456789";
        let m = masker(&[secret])?;
        for prefix in ["", "u", "us", "usr", "user:"] {
            for suffix in ["", "\n", ":x", "::tail"] {
                let encoded = base64_encode(format!("{prefix}{secret}{suffix}").as_bytes());
                let masked = m.mask(encoded.clone());
                assert!(masked.contains(MASK), "{prefix:?} {suffix:?}: {masked}");
                let survivors: usize = masked.replace(MASK, "").len();
                let around = (prefix.len() + suffix.len()).div_ceil(3) * 4 + 8;
                assert!(survivors <= around, "{prefix:?} {suffix:?}: {masked}");
            }
        }
        Ok(())
    }

    #[test]
    fn masks_each_line_of_multiline_and_wrapped_secrets() -> Result<(), IsolationError> {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj".repeat(3);
        let pem = format!("-----BEGIN KEY-----\r\n{body}\r\n  indented-part\n-----END KEY-----\n");
        let m = masker(&[&pem])?;
        for line in pem.lines() {
            assert!(!m.mask(line.to_owned()).contains(line.trim()));
        }
        assert_eq!(m.mask(json_escape(&pem)), MASK);
        for width in BASE64_WRAP_WIDTHS {
            for line in base64_encode(pem.as_bytes()).as_bytes().chunks(width) {
                let line = String::from_utf8_lossy(line).into_owned();
                assert!(m.mask(line.clone()).starts_with(MASK), "{line}");
            }
        }
        Ok(())
    }

    #[test]
    fn masks_secrets_split_by_terminal_control_sequences() -> Result<(), IsolationError> {
        let secret = "super-secret-prod-tökén";
        let m = masker(&[secret])?;
        for (text, expected) in [
            (
                "a \x1b[31msuper-secret-prod-tökén\x1b[0m b",
                "a \x1b[31m***\x1b[0m b",
            ),
            ("a super-\x1b[31msecret\x1b[0m-prod-tökén b", "a *** b"),
            (
                "\x1b[1;32ms\x1b[Kuper-secret-prod-tö\x1b[0mkén",
                "\x1b[1;32m***",
            ),
            (
                "super-\x1b]8;;http://x\x07secret\x1b]0;t\x1b\\-prod-tökén.",
                "***.",
            ),
            ("super-\x1bMsecret-\rprod-\x1b\r\x1b[mtökén\r\n", "***\r\n"),
            // Charset designators (e.g. `tput sgr0`'s `\x1b(B`) and C0/DEL controls.
            ("a super-\x1b(Bsecret\x1b)0-prod-tökén b", "a *** b"),
            (
                "a super-\x00sec\x08ret-\x0bprod\x0c-\x1ftö\x7fkén b",
                "a *** b",
            ),
            // Tabs and newlines remain intact and do not bridge across distinct tokens.
            ("super-\tsecret-prod-tökén", "super-\tsecret-prod-tökén"),
            // The value is inside the sequence itself, and the sequence never ends.
            (
                "\x1b]8;;http://super-secret-prod-tökén",
                "\x1b]8;;http://***",
            ),
            ("é\x1b[31mé\x1b[", "é\x1b[31mé\x1b["),
        ] {
            let masked = m.mask(text.to_owned());
            assert_eq!(masked, expected);
            let plain = PlainView::new(masked.as_bytes()).map_or(masked.into_bytes(), |v| v.bytes);
            assert!(!String::from_utf8_lossy(&plain).contains(secret));
        }

        let encoded = base64_encode(secret.as_bytes());
        let colored = format!("{}\x1b[0m{}", &encoded[..9], &encoded[9..]);
        assert_eq!(m.mask(colored), MASK);

        let mut bytes = b"\xffsuper-\x1b[1msecret-prod-t\xc3\xb6k\xc3\xa9n\xff".to_vec();
        let len = bytes.len();
        m.mask_bytes(&mut bytes);
        assert_eq!(
            bytes,
            [b"\xff", "*".repeat(len - 2).as_bytes(), b"\xff"].concat()
        );
        Ok(())
    }

    #[test]
    fn masked_paths_keep_their_separators() -> Result<(), IsolationError> {
        let m = masker(&["tok-12345", "org/key-678"])?;
        for (path, expected) in [
            ("out/tok-12345/a.txt", "out/___/a.txt"),
            ("out/pre-tok-12345.log", "out/pre-___.log"),
            ("out/org/key-678/b", "out/___/___/b"),
            ("out/plain.txt", "out/plain.txt"),
        ] {
            assert_eq!(m.mask_path(path.to_owned()), expected);
        }
        Ok(())
    }

    #[test]
    fn merges_overlaps_and_ignores_short_values() -> Result<(), IsolationError> {
        let m = masker(&["abcdef", "defghi", "xyz", ""])?;
        assert_eq!(m.mask("1abcdefghi2 xyz".to_owned()), "1***2 xyz");
        assert_eq!(m.mask("abcdefabcdef".to_owned()), MASK);

        let mut bytes = b"\x00abcdef\xffdefghi".to_vec();
        m.mask_bytes(&mut bytes);
        assert_eq!(bytes, b"\x00******\xff******");

        assert_eq!(masker(&[])?.mask("abcd".to_owned()), "abcd");
        assert!(!format!("{m:?}").contains("abc"));
        Ok(())
    }
}
