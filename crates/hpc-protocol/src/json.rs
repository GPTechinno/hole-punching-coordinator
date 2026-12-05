//! The JSON the messages need: flat objects whose values are strings, unsigned integers,
//! booleans, `null` or arrays of strings; read into [`Value`]s, written by [`Writer`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// A value of a message's field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Strings(Vec<String>),
}

/// Why a text is not a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not the JSON of a flat object.
    Syntax,
    /// A field the message needs is missing or of another type.
    Field(&'static str),
    /// The `type` is unknown.
    Type,
}

/// A flat JSON object: its fields in order.
#[derive(Debug, Default)]
pub struct Object(pub Vec<(String, Value)>);

impl Object {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn str(&self, key: &'static str) -> Result<&str, Error> {
        match self.get(key) {
            Some(Value::String(s)) => Ok(s),
            _ => Err(Error::Field(key)),
        }
    }

    /// A string or `null` (or missing).
    pub fn opt_str(&self, key: &'static str) -> Result<Option<&str>, Error> {
        match self.get(key) {
            Some(Value::String(s)) => Ok(Some(s)),
            None | Some(Value::Null) => Ok(None),
            _ => Err(Error::Field(key)),
        }
    }

    pub fn num(&self, key: &'static str) -> Result<u64, Error> {
        match self.get(key) {
            Some(Value::Number(n)) => Ok(*n),
            _ => Err(Error::Field(key)),
        }
    }

    /// A number or `null` (or missing).
    pub fn opt_num(&self, key: &'static str) -> Result<Option<u64>, Error> {
        match self.get(key) {
            Some(Value::Number(n)) => Ok(Some(*n)),
            None | Some(Value::Null) => Ok(None),
            _ => Err(Error::Field(key)),
        }
    }

    pub fn bool(&self, key: &'static str) -> Result<bool, Error> {
        match self.get(key) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(Error::Field(key)),
        }
    }

    pub fn strings(&self, key: &'static str) -> Result<&[String], Error> {
        match self.get(key) {
            Some(Value::Strings(v)) => Ok(v),
            _ => Err(Error::Field(key)),
        }
    }
}

struct Reader<'a> {
    s: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn space(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.space();
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> Result<(), Error> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(Error::Syntax)
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Error> {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(Error::Syntax)
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self.s.get(self.i..self.i + 4).ok_or(Error::Syntax)?;
        self.i += 4;
        let text = core::str::from_utf8(digits).map_err(|_| Error::Syntax)?;
        u32::from_str_radix(text, 16).map_err(|_| Error::Syntax)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.eat(b'"')?;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i).ok_or(Error::Syntax)?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or(Error::Syntax)?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xD800..0xDC00).contains(&code) {
                                // a surrogate pair
                                self.literal(b"\\u")?;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(Error::Syntax);
                                }
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            }
                            char::from_u32(code).ok_or(Error::Syntax)?
                        }
                        _ => return Err(Error::Syntax),
                    };
                    let mut buf = [0; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(Error::Syntax),
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| Error::Syntax)
    }

    fn number(&mut self) -> Result<u64, Error> {
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if self.i == start || (self.s[start] == b'0' && self.i - start > 1) {
            return Err(Error::Syntax);
        }
        let text = core::str::from_utf8(&self.s[start..self.i]).map_err(|_| Error::Syntax)?;
        text.parse().map_err(|_| Error::Syntax)
    }

    fn value(&mut self) -> Result<Value, Error> {
        match self.peek().ok_or(Error::Syntax)? {
            b'"' => Ok(Value::String(self.string()?)),
            b'n' => self.literal(b"null").map(|()| Value::Null),
            b't' => self.literal(b"true").map(|()| Value::Bool(true)),
            b'f' => self.literal(b"false").map(|()| Value::Bool(false)),
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Value::Strings(items));
                }
                loop {
                    if self.peek() != Some(b'"') {
                        return Err(Error::Syntax);
                    }
                    items.push(self.string()?);
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Strings(items));
                        }
                        _ => return Err(Error::Syntax),
                    }
                }
            }
            c if c.is_ascii_digit() => Ok(Value::Number(self.number()?)),
            _ => Err(Error::Syntax),
        }
    }
}

/// Reads a flat JSON object.
pub fn parse(text: &str) -> Result<Object, Error> {
    let mut r = Reader {
        s: text.as_bytes(),
        i: 0,
    };
    r.eat(b'{')?;
    let mut fields = Vec::new();
    if r.peek() == Some(b'}') {
        r.i += 1;
    } else {
        loop {
            if r.peek() != Some(b'"') {
                return Err(Error::Syntax);
            }
            let key = r.string()?;
            r.eat(b':')?;
            let value = r.value()?;
            fields.push((key, value));
            match r.peek() {
                Some(b',') => r.i += 1,
                Some(b'}') => {
                    r.i += 1;
                    break;
                }
                _ => return Err(Error::Syntax),
            }
        }
    }
    r.space();
    if r.i != r.s.len() {
        return Err(Error::Syntax);
    }
    Ok(Object(fields))
}

fn escape(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Writes a flat JSON object, field by field.
pub struct Writer {
    out: String,
    first: bool,
}

impl Writer {
    /// An object whose `type` is `kind`.
    pub fn new(kind: &str) -> Self {
        let mut w = Self {
            out: String::from("{"),
            first: true,
        };
        w.str("type", kind);
        w
    }

    fn key(&mut self, key: &str) {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        escape(&mut self.out, key);
        self.out.push(':');
    }

    pub fn str(&mut self, key: &str, value: &str) -> &mut Self {
        self.key(key);
        escape(&mut self.out, value);
        self
    }

    pub fn opt_str(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        match value {
            Some(v) => self.str(key, v),
            None => self.null(key),
        }
    }

    pub fn num(&mut self, key: &str, value: u64) -> &mut Self {
        self.key(key);
        let _ = write!(self.out, "{value}");
        self
    }

    pub fn opt_num(&mut self, key: &str, value: Option<u64>) -> &mut Self {
        match value {
            Some(v) => self.num(key, v),
            None => self.null(key),
        }
    }

    pub fn bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.key(key);
        self.out.push_str(if value { "true" } else { "false" });
        self
    }

    pub fn null(&mut self, key: &str) -> &mut Self {
        self.key(key);
        self.out.push_str("null");
        self
    }

    pub fn strings<'a>(
        &mut self,
        key: &str,
        values: impl IntoIterator<Item = &'a str>,
    ) -> &mut Self {
        self.key(key);
        self.out.push('[');
        for (i, v) in values.into_iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            escape(&mut self.out, v);
        }
        self.out.push(']');
        self
    }

    pub fn finish(&mut self) -> String {
        self.out.push('}');
        core::mem::take(&mut self.out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn an_object_reads_back_what_was_written() {
        let text = Writer::new("x")
            .str("s", "a \"quoted\"\nline\\")
            .num("n", 1 << 40)
            .bool("b", true)
            .null("z")
            .strings("v", ["one", "two"])
            .finish();
        let o = parse(&text).unwrap();
        assert_eq!(o.str("type"), Ok("x"));
        assert_eq!(o.str("s"), Ok("a \"quoted\"\nline\\"));
        assert_eq!(o.num("n"), Ok(1 << 40));
        assert_eq!(o.bool("b"), Ok(true));
        assert_eq!(o.opt_str("z"), Ok(None));
        assert_eq!(o.strings("v").unwrap(), &["one", "two"]);
    }

    #[test]
    fn escapes_and_spaces_are_read() {
        let o = parse(" { \"k\" : \"\\u00e9\\ud83d\\ude00\\/\" , \"e\":[ ] } ").unwrap();
        assert_eq!(o.str("k"), Ok("é😀/"));
        assert_eq!(o.get("e"), Some(&Value::Strings(vec![])));
    }

    #[test]
    fn what_is_not_a_flat_object_is_refused() {
        for bad in [
            "",
            "[]",
            "{\"a\":}",
            "{\"a\":1,}",
            "{\"a\":-1}",
            "{\"a\":01}",
            "{\"a\":{}}",
            "{} x",
        ] {
            assert_eq!(parse(bad).map(|_| ()), Err(Error::Syntax), "{bad}");
        }
    }
}
