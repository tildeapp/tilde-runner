//! A strict JSON reader for the approved-releases list.
//!
//! It keeps what a general-purpose parser throws away: every object member in order, repeated keys
//! included, and each number's literal text. The caller then decides which repeated key wins,
//! whether a key is known and whether a number is a plain integer, as the list's rules require.
//!
//! It accepts exactly RFC 8259 text, one value with optional surrounding whitespace, in valid UTF-8,
//! and no more than [`MAX_DEPTH`] levels deep. A `\u` escape of a lone surrogate is refused, since it
//! names no character; `serde_json` refuses it for a string the same way.

use std::collections::HashSet;

/// One JSON value. Numbers keep their literal text; objects keep every member in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as its literal text.
    Number(&'a str),
    /// A string, its escapes decoded.
    String(String),
    /// An array, in order.
    Array(Vec<Value<'a>>),
    /// An object's members, in order, repeated keys included.
    Object(Vec<(String, Value<'a>)>),
}

/// The deepest nesting read: arrays and objects inside one another, the outermost counted. It is
/// `serde_json`'s limit, which the runner's earlier reader had. A v2 document a signer writes nests
/// five levels, and an envelope one for itself and one for each introduction, of which at most four
/// count.
pub const MAX_DEPTH: usize = 127;

/// Parses exactly one JSON value, refusing trailing data.
pub fn parse(bytes: &[u8]) -> Option<Value<'_>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut reader = Reader {
        text,
        bytes: text.as_bytes(),
        at: 0,
    };
    reader.skip_whitespace();
    let value = reader.value(0)?;
    reader.skip_whitespace();
    (reader.at == reader.bytes.len()).then_some(value)
}

/// Whether no object anywhere in `value` repeats a key. It runs on fetched bytes before their
/// signature is checked, so it is linear in the number of keys.
pub fn unique_keys(value: &Value<'_>) -> bool {
    match value {
        Value::Object(members) => {
            let mut seen: HashSet<&str> = HashSet::with_capacity(members.len());
            members
                .iter()
                .all(|(key, member)| seen.insert(key.as_str()) && unique_keys(member))
        }
        Value::Array(items) => items.iter().all(unique_keys),
        _ => true,
    }
}

/// An object's members looked up the way a strict decoder fills a struct: a key it does not know is
/// refused. The list reader refuses a repeated key first ([`unique_keys`]); given one anyway, the
/// last wins.
pub struct Fields<'v, 'a> {
    members: &'v [(String, Value<'a>)],
}

impl<'v, 'a> Fields<'v, 'a> {
    /// The members of an object whose every key is in `known`. Anything that is not an object,
    /// `null` included, is refused.
    pub fn of(value: &'v Value<'a>, known: &[&str]) -> Option<Self> {
        let Value::Object(members) = value else {
            return None;
        };
        members
            .iter()
            .all(|(key, _)| known.contains(&key.as_str()))
            .then_some(Self { members })
    }

    /// The last member named `key`, or `None` when there is none.
    pub fn get(&self, key: &str) -> Option<&'v Value<'a>> {
        self.members
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// The member named `key`, with `null` read as absent.
    pub fn present(&self, key: &str) -> Option<&'v Value<'a>> {
        self.get(key).filter(|value| **value != Value::Null)
    }
}

/// A string read the way Go fills a plain `string` field: `null` and absence leave it empty; any
/// other kind of value is a type error.
pub fn plain_string(value: Option<&Value<'_>>) -> Option<String> {
    match value {
        None | Some(Value::Null) => Some(String::new()),
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => None,
    }
}

/// A `[]string` read the way Go fills one: every element must be a string, and a `null` element
/// leaves an empty string.
pub fn string_array(value: &Value<'_>) -> Option<Vec<String>> {
    let Value::Array(items) = value else {
        return None;
    };
    items.iter().map(|item| plain_string(Some(item))).collect()
}

/// A `uint64` read from an integer literal without sign, fraction or exponent that fits in 64
/// bits.
pub fn unsigned(value: &Value<'_>) -> Option<u64> {
    let Value::Number(literal) = value else {
        return None;
    };
    if !literal.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    literal.parse().ok()
}

struct Reader<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn advance(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.advance();
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.advance();
        }
    }

    fn expect(&mut self, literal: &[u8]) -> Option<()> {
        let end = self.at.checked_add(literal.len())?;
        (self.bytes.get(self.at..end)? == literal).then(|| self.at = end)
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        match self.peek()? {
            b'n' => self.expect(b"null").map(|()| Value::Null),
            b't' => self.expect(b"true").map(|()| Value::Bool(true)),
            b'f' => self.expect(b"false").map(|()| Value::Bool(false)),
            b'"' => self.string().map(Value::String),
            b'[' => self.array(depth),
            b'{' => self.object(depth),
            b'-' | b'0'..=b'9' => self.number().map(Value::Number),
            _ => None,
        }
    }

    fn deeper(depth: usize) -> Option<usize> {
        let depth = depth.checked_add(1)?;
        (depth <= MAX_DEPTH).then_some(depth)
    }

    fn array(&mut self, depth: usize) -> Option<Value<'a>> {
        let depth = Self::deeper(depth)?;
        self.advance();
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b']' {
            self.advance();
            return Some(Value::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth)?);
            self.skip_whitespace();
            match self.next()? {
                b',' => {}
                b']' => return Some(Value::Array(items)),
                _ => return None,
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value<'a>> {
        let depth = Self::deeper(depth)?;
        self.advance();
        let mut members = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b'}' {
            self.advance();
            return Some(Value::Object(members));
        }
        loop {
            self.skip_whitespace();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.next()? != b':' {
                return None;
            }
            self.skip_whitespace();
            let value = self.value(depth)?;
            members.push((key, value));
            self.skip_whitespace();
            match self.next()? {
                b',' => {}
                b'}' => return Some(Value::Object(members)),
                _ => return None,
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.advance();
        }
        self.at.saturating_sub(start)
    }

    fn number(&mut self) -> Option<&'a str> {
        let start = self.at;
        if self.peek()? == b'-' {
            self.advance();
        }
        match self.peek()? {
            b'0' => self.advance(),
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.advance();
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.advance();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.advance();
            }
            if self.digits() == 0 {
                return None;
            }
        }
        self.text.get(start..self.at)
    }

    fn hex4(&mut self) -> Option<u32> {
        let end = self.at.checked_add(4)?;
        let digits = self.text.get(self.at..end)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        self.at = end;
        u32::from_str_radix(digits, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        self.advance();
        let mut out = String::new();
        loop {
            let start = self.at;
            while matches!(self.peek(), Some(byte) if byte != b'"' && byte != b'\\' && byte >= 0x20)
            {
                self.advance();
            }
            out.push_str(self.text.get(start..self.at)?);
            match self.next()? {
                b'"' => return Some(out),
                b'\\' => out.push(self.escape()?),
                _ => return None,
            }
        }
    }

    fn escape(&mut self) -> Option<char> {
        Some(match self.next()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let unit = self.hex4()?;
                if (0xD800..0xDC00).contains(&unit) {
                    // A high surrogate is a character only with the escaped low surrogate that follows
                    // at once.
                    self.expect(b"\\u")?;
                    let low = self.hex4().filter(|low| (0xDC00..0xE000).contains(low))?;
                    let high = unit.checked_sub(0xD800)?;
                    let low = low.checked_sub(0xDC00)?;
                    let scalar = high
                        .checked_mul(0x400)?
                        .checked_add(low)?
                        .checked_add(0x1_0000)?;
                    char::from_u32(scalar)?
                } else {
                    // A low surrogate on its own is no character, so `from_u32` refuses it.
                    char::from_u32(unit)?
                }
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
#[path = "json_tests.rs"]
mod tests;
