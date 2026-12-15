use std::collections::HashSet;

use serde_json::Value;

use crate::domain::{JsonPointer, SyntheticMarker, MAX_JSON_DEPTH};
use crate::error::CoreError;

/// Strict RFC 8259 JSON structural pre-validator.
///
/// Enforces:
/// - Maximum payload byte size (`max_bytes`)
/// - Maximum container nesting depth (`max_depth`)
/// - Rejection of duplicate object member names at every nesting level (after JSON string unescaping)
/// - Exact single root value with no trailing garbage
pub fn validate_strict_json_bytes(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<(), CoreError> {
    if bytes.len() > max_bytes {
        return Err(CoreError::RuleTooLarge {
            max_bytes,
            actual_bytes: bytes.len(),
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| CoreError::MalformedJson {
        offset: err.valid_up_to(),
        detail: "invalid UTF-8 sequence".to_owned(),
    })?;

    let mut scanner = JsonScanner::new(text, max_depth);
    scanner.skip_ws();
    scanner.parse_value(0)?;
    scanner.skip_ws();
    if !scanner.is_eof() {
        return Err(CoreError::MalformedJson {
            offset: scanner.pos,
            detail: "unexpected trailing content after root JSON value".to_owned(),
        });
    }
    Ok(())
}

/// Parses bounded, strictly validated JSON bytes into a `serde_json::Value`.
///
/// Rejects oversized payloads, excessive nesting, malformed JSON, and duplicate keys.
pub fn parse_strict_json_value(bytes: &[u8], max_bytes: usize) -> Result<Value, CoreError> {
    validate_strict_json_bytes(bytes, max_bytes, MAX_JSON_DEPTH)?;
    serde_json::from_slice(bytes).map_err(|err| CoreError::MalformedJson {
        offset: err.column(),
        detail: err.to_string(),
    })
}

/// Evaluates an RFC 6901 JSON Pointer against a parsed JSON value and returns a scalar string.
///
/// Only JSON strings (or exact integer/boolean representations if needed? Strictly string per SDE 5.1)
/// are compared; here we match exact JSON strings.
pub fn extract_json_pointer_string<'a>(value: &'a Value, pointer: &JsonPointer) -> Option<&'a str> {
    let mut current = value;
    for token in pointer.tokens() {
        match current {
            Value::Object(map) => {
                current = map.get(&token)?;
            }
            Value::Array(items) => {
                if token.is_empty()
                    || (token.len() > 1 && token.starts_with('0'))
                    || !token.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let index: usize = token.parse().ok()?;
                current = items.get(index)?;
            }
            _ => return None,
        }
    }
    current.as_str()
}

/// Iteratively inspects all object keys and string values in a parsed JSON value
/// for any configured synthetic protected marker (SDE Section 6.2 & T11).
pub fn contains_any_protected_marker(value: &Value, markers: &[SyntheticMarker]) -> bool {
    if markers.is_empty() {
        return false;
    }

    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(s) => {
                if markers.iter().any(|m| s.contains(m.as_str())) {
                    return true;
                }
            }
            Value::Array(items) => {
                stack.extend(items.iter());
            }
            Value::Object(map) => {
                for (key, val) in map {
                    if markers.iter().any(|m| key.contains(m.as_str())) {
                        return true;
                    }
                    stack.push(val);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    false
}

struct JsonScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(input: &'a str, max_depth: usize) -> Self {
        Self {
            text: input,
            bytes: input.as_bytes(),
            pos: 0,
            max_depth,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, detail: impl Into<String>) -> CoreError {
        CoreError::MalformedJson {
            offset: self.pos,
            detail: detail.into(),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), CoreError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        let next_depth = depth.checked_add(1).ok_or(CoreError::NestingTooDeep {
            max_depth: self.max_depth,
        })?;
        match b {
            b'{' => self.parse_object(next_depth),
            b'[' => self.parse_array(next_depth),
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => self.expect_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
        }
    }

    fn parse_object(&mut self, next_depth: usize) -> Result<(), CoreError> {
        if next_depth > self.max_depth {
            return Err(CoreError::NestingTooDeep {
                max_depth: self.max_depth,
            });
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }

        let mut seen = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected object key string"));
            }
            let key = self.parse_string()?;
            if seen.contains(&key) {
                return Err(CoreError::DuplicateJsonKey { key });
            }
            seen.insert(key);
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` after object key"));
            }
            self.pos += 1;
            self.parse_value(next_depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected `,` or `}` in object")),
            }
        }
    }

    fn parse_array(&mut self, next_depth: usize) -> Result<(), CoreError> {
        if next_depth > self.max_depth {
            return Err(CoreError::NestingTooDeep {
                max_depth: self.max_depth,
            });
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }

        loop {
            self.parse_value(next_depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected `,` or `]` in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, CoreError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                let end = self
                                    .pos
                                    .checked_add(2)
                                    .ok_or_else(|| self.err("unpaired high UTF-16 surrogate"))?;
                                if self.bytes.get(self.pos..end) != Some(b"\\u") {
                                    return Err(self.err("unpaired high UTF-16 surrogate"));
                                }
                                self.pos = end;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low UTF-16 surrogate"));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unexpected low UTF-16 surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid JSON string escape")),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                0x20..=0x7F => {
                    out.push(char::from(b));
                    self.pos += 1;
                }
                _ => {
                    let ch = self
                        .text
                        .get(self.pos..)
                        .and_then(|rest| rest.chars().next())
                        .ok_or_else(|| self.err("invalid UTF-8 boundary in JSON string"))?;
                    out.push(ch);
                    self.pos = self
                        .pos
                        .checked_add(ch.len_utf8())
                        .ok_or_else(|| self.err("JSON string offset overflow"))?;
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, CoreError> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| self.err("incomplete \\uXXXX escape"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| self.err("incomplete \\uXXXX escape"))?;
        let hex_str = std::str::from_utf8(slice).map_err(|_| self.err("non-UTF8 hex escape"))?;
        let val = u16::from_str_radix(hex_str, 16)
            .map_err(|_| self.err("invalid hex digit in \\uXXXX escape"))?;
        self.pos = end;
        Ok(val)
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), CoreError> {
        let Some(end) = self.pos.checked_add(lit.len()) else {
            return Err(self.err("invalid JSON literal"));
        };
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_number(&mut self) -> Result<(), CoreError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}
