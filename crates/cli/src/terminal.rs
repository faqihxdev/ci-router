use std::borrow::Cow;
use std::iter::Peekable;
use std::str::Chars;

const ESC: char = '\u{1b}';

/// Removes control characters and escape sequences that can retitle, repaint, query or script
/// the terminal. Tabs, line feeds and `ESC [ ... m` colour codes stay.
pub fn sanitize(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_unsafe_control) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ESC => match chars.peek() {
                Some('[') => {
                    chars.next();
                    if let Some(params) = read_csi(&mut chars) {
                        out.push_str("\u{1b}[");
                        out.push_str(&params);
                        out.push('m');
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    skip_string(&mut chars);
                }
                _ => {
                    while chars.next_if(|c| matches!(c, ' '..='/')).is_some() {}
                    chars.next_if(|c| matches!(c, '0'..='~'));
                }
            },
            '\u{9b}' => {
                read_csi(&mut chars);
            }
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => skip_string(&mut chars),
            c if is_unsafe_control(c) => {}
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn is_unsafe_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n')
}

/// Consumes a control sequence after its introducer. Returns the parameters of a plain colour
/// sequence, or `None` for anything else.
fn read_csi(chars: &mut Peekable<Chars<'_>>) -> Option<String> {
    let mut params = String::new();
    while let Some(c) = chars.next_if(|c| matches!(c, ' '..='?')) {
        params.push(c);
    }
    let last = chars.next_if(|c| matches!(c, '@'..='~'))?;
    let plain = params
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ';' | ':'));
    (last == 'm' && plain).then_some(params)
}

/// Consumes an OSC, DCS, SOS, PM or APC string up to its terminator or the end of the line.
fn skip_string(chars: &mut Peekable<Chars<'_>>) {
    while let Some(c) = chars.next_if(|c| *c != '\n') {
        match c {
            '\u{7}' | '\u{9c}' => return,
            ESC => {
                chars.next_if_eq(&'\\');
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize;

    #[test]
    fn keeps_plain_text_and_colours() {
        for text in [
            "plain\ttext\nnext line",
            "caf\u{e9} \u{4f60}\u{597d}",
            "\u{1b}[1;31merror\u{1b}[0m \u{1b}[38:5:9mx\u{1b}[m",
        ] {
            assert_eq!(sanitize(text), text);
        }
    }

    #[test]
    fn strips_sequences_that_control_the_terminal() {
        for (input, want) in [
            ("a\u{1b}]0;title\u{7}b", "ab"),
            ("a\u{1b}]52;c;cm0gLXJm\u{1b}\\b", "ab"),
            (
                "a\u{1b}]8;;https://evil.example\u{1b}\\link\u{1b}]8;;\u{1b}\\b",
                "alinkb",
            ),
            ("a\u{1b}Pq#0\u{1b}\\b", "ab"),
            ("a\u{1b}_Gf=1;AAAA\u{1b}\\b", "ab"),
            ("a\u{1b}^pm\u{9c}b", "ab"),
            ("a\u{1b}]0;unterminated\nb", "a\nb"),
            ("a\u{1b}[2J\u{1b}[1;1Hb", "ab"),
            ("a\u{1b}[?1049hb\u{1b}[6nc", "abc"),
            ("a\u{1b}[>4;2mb\u{1b}[0 mc", "abc"),
            ("a\u{1b}cb\u{1b}(0c\u{1b}7d", "abcd"),
            ("a\u{9b}2Jb\u{9d}0;t\u{7}c\u{85}d", "abcd"),
            ("a\rb\u{8}c\u{7}d\0e\u{7f}f", "abcdef"),
            ("a\u{1b}", "a"),
            ("a\u{1b}[12", "a"),
        ] {
            assert_eq!(sanitize(input), want, "{input:?}");
        }
    }

    #[test]
    fn removed_sequences_cannot_join_into_a_new_one() {
        for input in [
            "\u{1b}\u{1b}[2J[2J",
            "\u{1b}[\u{1b}[2J2J",
            "\u{1b}\u{7}[2J",
            "\u{1b}[31\u{1b}[2Jm",
        ] {
            let out = sanitize(input);
            assert!(!out.contains('\u{1b}'), "{input:?} -> {out:?}");
        }
    }
}
