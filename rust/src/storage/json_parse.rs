use super::V;
use serde_json::value::RawValue;

// Visit each container once. Let serde_json validate and unescape individual
// scalars so numeric spelling and the existing duplicate-key policy survive.
pub(super) fn parse(s: &str) -> Result<V, String> {
    if s.len() > 64 * 1024 * 1024 {
        return Err("JSON input too large".into());
    }
    let mut parser = Cursor(s);
    let result = parser.value(0)?;
    parser.space();
    if !parser.0.is_empty() {
        return Err("trailing data".into());
    }
    Ok(result)
}
struct Cursor<'a>(&'a str);
impl<'a> Cursor<'a> {
    fn space(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }
    fn eat(&mut self, byte: char) -> bool {
        self.space();
        if let Some(tail) = self.0.strip_prefix(byte) {
            self.0 = tail;
            true
        } else {
            false
        }
    }
    fn scalar<T: serde::Deserialize<'a>>(&mut self) -> Result<T, String> {
        let mut iter = serde_json::Deserializer::from_str(self.0).into_iter::<T>();
        let value = iter
            .next()
            .ok_or("missing value")?
            .map_err(|e| e.to_string())?;
        self.0 = &self.0[iter.byte_offset()..];
        Ok(value)
    }
    fn value(&mut self, depth: usize) -> Result<V, String> {
        if depth > 96 {
            return Err("depth".into());
        }
        if self.eat('{') {
            let mut rows = Vec::new();
            let mut indices = std::collections::HashMap::new();
            if !self.eat('}') {
                loop {
                    let key: String = self.scalar()?;
                    if !self.eat(':') {
                        return Err("expected colon".into());
                    }
                    let value = self.value(depth + 1)?;
                    if let Some(&i) = indices.get(&key) {
                        rows[i] = (key, value);
                    } else {
                        indices.insert(key.clone(), rows.len());
                        rows.push((key, value));
                    }
                    if self.eat('}') {
                        break;
                    }
                    if !self.eat(',') {
                        return Err("expected object delimiter".into());
                    }
                }
            }
            Ok(V::Object(rows))
        } else if self.eat('[') {
            let mut rows = Vec::new();
            if !self.eat(']') {
                loop {
                    rows.push(self.value(depth + 1)?);
                    if self.eat(']') {
                        break;
                    }
                    if !self.eat(',') {
                        return Err("expected array delimiter".into());
                    }
                }
            }
            Ok(V::Array(rows))
        } else if self.0.starts_with('"') {
            self.scalar().map(V::String)
        } else {
            Ok(V::Atom(self.scalar::<&RawValue>()?.get().to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers_preserve_spelling_without_float_conversion() {
        let input = "[1E+09,1e-0009,-0,1.2300,123456789012345678901234567890,1e9999]";
        assert_eq!(parse(input).unwrap().emit(false, 0), input);
    }
    #[test]
    fn duplicate_keys_keep_first_position_and_last_value() {
        assert_eq!(
            parse(r#"{"a":1,"b":2,"a":3,"\u0062":4}"#)
                .unwrap()
                .emit(false, 0),
            r#"{"a":3,"b":4}"#
        );
    }
    #[test]
    fn null_false_unicode_and_special_keys_are_not_sentinels() {
        let s = r#"{"$serde_json::private::Number":"1E9","x":null,"b":false,"emoji":"\ud83d\ude00","nul":"\u0000"}"#;
        let v = parse(s).unwrap();
        assert_eq!(v.get("emoji").unwrap().text(), Some("😀"));
        assert_eq!(v.get("nul").unwrap().text(), Some("\0"));
        assert!(!v.get("b").unwrap().truth());
        assert_eq!(
            v.get("$serde_json::private::Number").unwrap().text(),
            Some("1E9")
        );
    }
    #[test]
    fn rejects_invalid_syntax_and_non_json_whitespace() {
        for s in [
            "",
            "{}x",
            "[1,]",
            "01",
            "NaN",
            "\u{a0}{}",
            r#""\ud800""#,
            r#""\udc00""#,
            r#"{"a":"\q"}"#,
        ] {
            assert!(parse(s).is_err(), "{s:?}");
        }
    }
    #[test]
    fn depth_limit_matches_existing_contract() {
        assert!(parse(&("[".repeat(96) + "0" + &"]".repeat(96))).is_ok());
        for n in [97, 128, 1000, 10000] {
            assert!(parse(&("[".repeat(n) + "0" + &"]".repeat(n))).is_err());
        }
    }
}
