//! The JSON a list is written in. A signature covers these exact bytes, so they are written here,
//! by rules this file states, and not left to a library's formatting: members in the order given, no
//! space in the compact form, two spaces a level in the indented one, and in a string the escapes
//! `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\u00xx` in lower case for the other control
//! characters and for `<`, `>` and `&`, with U+2028 and U+2029 escaped too.
//!
//! Every list published so far was written this way, so the same document signs to the same bytes.

/// One JSON value to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// A whole number.
    Number(u64),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, its members in the order they are written.
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    /// A string value.
    pub fn text(value: &str) -> Self {
        Json::Text(value.to_owned())
    }

    /// The value with no space in it.
    pub fn compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, None);
        out
    }

    /// The value over lines, two spaces a level.
    pub fn indented(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, Some(0));
        out
    }

    fn write(&self, out: &mut String, level: Option<usize>) {
        match self {
            Json::Number(value) => out.push_str(&value.to_string()),
            Json::Text(value) => write_text(out, value),
            Json::Array(items) => write_all(out, level, ['[', ']'], items, |out, item, level| {
                item.write(out, level);
            }),
            Json::Object(members) => {
                write_all(
                    out,
                    level,
                    ['{', '}'],
                    members,
                    |out, (name, value), level| {
                        write_text(out, name);
                        out.push_str(if level.is_some() { ": " } else { ":" });
                        value.write(out, level);
                    },
                );
            }
        }
    }
}

fn write_all<T>(
    out: &mut String,
    level: Option<usize>,
    [open, close]: [char; 2],
    items: &[T],
    each: impl Fn(&mut String, &T, Option<usize>),
) {
    let inner = level.map(|level| level.saturating_add(1));
    let line = |out: &mut String, level: Option<usize>| {
        if let Some(level) = level {
            out.push('\n');
            out.push_str(&"  ".repeat(level));
        }
    };
    out.push(open);
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        line(out, inner);
        each(out, item, inner);
    }
    if !items.is_empty() {
        line(out, level);
    }
    out.push(close);
}

fn write_text(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\u{1f}' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            _ => out.push(character),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_escapes_what_the_lists_always_escaped() {
        for (text, written) in [
            ("v0.1.0-m1.47", r#""v0.1.0-m1.47""#),
            ("a\"b\\c/d", r#""a\"b\\c/d""#),
            ("\u{8}\u{c}\n\r\t", r#""\b\f\n\r\t""#),
            ("\0\u{1f}\u{7f}", "\"\\u0000\\u001f\u{7f}\""),
            ("<a & b>", r#""\u003ca \u0026 b\u003e""#),
            ("\u{2028}\u{2029}é🙂", "\"\\u2028\\u2029é🙂\""),
        ] {
            assert_eq!(Json::text(text).compact(), written);
        }
    }

    #[test]
    fn a_value_is_compact_or_over_lines() {
        let value = Json::Object(vec![
            ("version", Json::Number(u64::MAX)),
            ("ios", Json::Array(vec![Json::Number(1), Json::Number(4)])),
            ("revoked", Json::Array(vec![])),
            ("router", Json::Object(vec![("repo", Json::text("a/b"))])),
            ("empty", Json::Object(vec![])),
        ]);
        assert_eq!(
            value.compact(),
            r#"{"version":18446744073709551615,"ios":[1,4],"revoked":[],"router":{"repo":"a/b"},"empty":{}}"#
        );
        assert_eq!(
            value.indented(),
            "{\n  \"version\": 18446744073709551615,\n  \"ios\": [\n    1,\n    4\n  ],\n  \"revoked\": [],\n  \
             \"router\": {\n    \"repo\": \"a/b\"\n  },\n  \"empty\": {}\n}"
        );
    }
}
