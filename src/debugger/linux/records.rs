//! Borrowed MI result fields. The transport bounds each line. Split only at
//! the current nesting level so quoted symbols cannot inject fields or rows.
use std::io;

fn invalid() -> io::Error {
    io::Error::other("Malformed GDB result")
}

pub(super) fn body(line: &str) -> io::Result<&str> {
    line.split_once(',')
        .map(|(_, fields)| fields)
        .ok_or_else(invalid)
}

pub(super) fn fields(mut input: &str) -> io::Result<Vec<(&str, &str)>> {
    let mut result = Vec::new();
    while !input.is_empty() {
        if result.len() >= 4096 {
            return Err(invalid());
        }
        let key = if input.starts_with(['{', '[', '"']) {
            ""
        } else {
            let (name, tail) = input.split_once('=').ok_or_else(invalid)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return Err(invalid());
            }
            input = tail;
            name
        };
        let mut ends = [0; 16];
        let mut depth = 0;
        let mut quoted = false;
        let mut escaped = false;
        let mut end = None;
        for (i, c) in input.bytes().enumerate() {
            if quoted {
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == b'"' {
                    quoted = false;
                }
            } else {
                match c {
                    b'"' => quoted = true,
                    b'{' | b'[' => {
                        *ends.get_mut(depth).ok_or_else(invalid)? =
                            if c == b'{' { b'}' } else { b']' };
                        depth += 1;
                    }
                    b'}' | b']' => {
                        if depth == 0 || ends[depth - 1] != c {
                            return Err(invalid());
                        }
                        depth -= 1;
                    }
                    _ if depth == 0 => return Err(invalid()),
                    _ => {}
                }
            }
            if depth == 0 && !quoted {
                end = Some(i);
                break;
            }
        }
        let i = end.ok_or_else(invalid)?;
        result.push((key, &input[1..i]));
        input = &input[i + 1..];
        if !input.is_empty() {
            input = input.strip_prefix(',').ok_or_else(invalid)?;
        }
    }
    Ok(result)
}

pub(super) fn get<'a>(row: &[(&str, &'a str)], key: &str) -> Option<&'a str> {
    row.iter().find_map(|&(k, v)| (k == key).then_some(v))
}

pub(super) fn required<'a>(row: &[(&str, &'a str)], key: &str) -> io::Result<&'a str> {
    get(row, key).ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoted_and_nested_fields_do_not_shadow_real_ids() {
        let row = fields(r#"name="a\",id=\"7\"}",frame={args=[{id="8"}]},id="3""#).unwrap();
        assert_eq!(get(&row, "id"), Some("3"));
        assert!(fields("x=[{]").is_err());
        assert!(fields("id=\"partial").is_err());
        assert!(fields(&"[".repeat(17)).is_err());
    }
}
