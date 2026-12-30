/// Returns the longest prefix of `s` that is at most `max_bytes` long and ends on a character
/// boundary.
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Percent-encodes everything except RFC 3986 unreserved characters, so the result is always a
/// single URL path segment or query component.
#[must_use]
pub fn percent_encode_component(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_never_splits_a_character() {
        assert_eq!(truncate_utf8("abcdef", 4), "abcd");
        assert_eq!(truncate_utf8("abc", 4), "abc");
        assert_eq!(truncate_utf8("ab€cd", 3), "ab");
        assert_eq!(truncate_utf8("ab€cd", 4), "ab");
        assert_eq!(truncate_utf8("ab€cd", 5), "ab€");
        assert_eq!(truncate_utf8("🦀", 2), "");
    }

    #[test]
    fn percent_encoding_yields_one_component() {
        assert_eq!(
            percent_encode_component("heads/../a?b#c d%é"),
            "heads%2F..%2Fa%3Fb%23c%20d%25%C3%A9"
        );
        assert_eq!(percent_encode_component("A-z_0.9~"), "A-z_0.9~");
    }
}
