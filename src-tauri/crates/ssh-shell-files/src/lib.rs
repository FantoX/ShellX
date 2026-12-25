use serde_json::{Value, json};

const SHELL_PRELUDE_TEMPLATE: &str = r#"export LC_ALL=C; unset CDPATH;
decode() {
  value=$(printf '%b_' "$1"); value=\${value%_};
  case "$value" in /*|./*|../*) ;; *) value="./$value";; esac;
};
decode "$1"; p=$value; shift;"#;
const READDIR_TEMPLATE: &str = r#"cd "$p" && test -r . && test -x . || exit 1;
for item in ./* ./.*; do
  case "$item" in ./.|./..) continue;; esac;
  [ -e "$item" ] || [ -L "$item" ] || continue;
  info=$(ls -ldn "$item") || exit 1;
  printf '%s\\000%s\\000' "\${item#./}" "$info";
done;"#;
const LSTAT_TEMPLATE: &str = r#"parent=\${p%/*}; test -x "\${parent:-/}" || exit 1;
[ -e "$p" ] || [ -L "$p" ] || exit 44; ls -ldn "$p""#;

fn expand_template(template: &str) -> String {
    template
        .replace("\\\\", "\\")
        .replace("\\${", "${")
        .replace('\n', " ")
}

pub fn build_shell_prelude() -> String {
    expand_template(SHELL_PRELUDE_TEMPLATE)
}

pub fn build_readdir_script() -> String {
    expand_template(READDIR_TEMPLATE)
}

pub fn build_lstat_script() -> String {
    expand_template(LSTAT_TEMPLATE)
}

pub fn encode_path(path: &str) -> Result<String, String> {
    if path.is_empty() || path.contains('\0') {
        return Err("Invalid remote path.".into());
    }
    let mut out = String::with_capacity(path.len() * 5);
    for byte in path.as_bytes() {
        out.push_str("\\0");
        out.push_str(&format!("{byte:03o}"));
    }
    Ok(out)
}

fn is_js_whitespace(c: char) -> bool {
    matches!(c, '\u{9}'..='\u{d}' | '\u{20}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn js_num_value(value: f64) -> Value {
    if value.is_nan() {
        json!({ "$num": "NaN" })
    } else if value.is_infinite() {
        json!({ "$num": if value > 0.0 { "Infinity" } else { "-Infinity" } })
    } else if value == 0.0 && value.is_sign_negative() {
        json!({ "$num": "-0" })
    } else {
        Value::from(value)
    }
}

fn parse_js_decimal_digits(digits: &str) -> f64 {
    digits.parse::<f64>().unwrap_or(f64::NAN)
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn skip_whitespace(&mut self) -> usize {
        let mut count = 0;
        while let Some(c) = self.peek() {
            if is_js_whitespace(c) {
                self.pos += c.len_utf8();
                count += 1;
            } else {
                break;
            }
        }
        count
    }

    fn take_digits(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        &self.text[start..self.pos]
    }
}

pub fn parse_attributes_data(line: &str) -> Result<Value, String> {
    const UNRECOGNIZED: &str = "The SSH shell returned an unrecognized file listing.";
    let bytes = line.as_bytes();
    if bytes.len() < 10 {
        return Err(UNRECOGNIZED.into());
    }
    let kind = bytes[0] as char;
    let base_mode: u32 = match kind {
        '-' => 0o100000,
        'd' => 0o040000,
        'l' => 0o120000,
        's' => 0o140000,
        'p' => 0o010000,
        'b' => 0o060000,
        'c' => 0o020000,
        _ => return Err(UNRECOGNIZED.into()),
    };
    for byte in &bytes[1..10] {
        if !matches!(byte, b'r' | b'w' | b'x' | b's' | b't' | b'S' | b'T' | b'-') {
            return Err(UNRECOGNIZED.into());
        }
    }
    let mut mode = base_mode;
    for index in 0..9 {
        let flag = bytes[1 + index];
        if matches!(flag, b'r' | b'w' | b'x' | b's' | b't') {
            mode |= 1 << (8 - index);
        }
    }
    if matches!(bytes[3], b's' | b'S') {
        mode |= 0o4000;
    }
    if matches!(bytes[6], b's' | b'S') {
        mode |= 0o2000;
    }
    if matches!(bytes[9], b't' | b'T') {
        mode |= 0o1000;
    }

    let mut cursor = Cursor {
        text: line,
        pos: 10,
    };
    if let Some(c) = cursor.peek()
        && matches!(c, '+' | '@' | '.')
    {
        cursor.pos += 1;
    }
    if cursor.skip_whitespace() == 0 {
        return Err(UNRECOGNIZED.into());
    }
    if cursor.take_digits().is_empty() {
        return Err(UNRECOGNIZED.into());
    }
    if cursor.skip_whitespace() == 0 {
        return Err(UNRECOGNIZED.into());
    }
    let uid_digits = cursor.take_digits();
    if uid_digits.is_empty() {
        return Err(UNRECOGNIZED.into());
    }
    if cursor.skip_whitespace() == 0 {
        return Err(UNRECOGNIZED.into());
    }
    let gid_digits = cursor.take_digits();
    if gid_digits.is_empty() {
        return Err(UNRECOGNIZED.into());
    }
    if cursor.skip_whitespace() == 0 {
        return Err(UNRECOGNIZED.into());
    }
    let size_digits = cursor.take_digits();
    if size_digits.is_empty() {
        return Err(UNRECOGNIZED.into());
    }
    let mut size_has_comma = false;
    if cursor.peek() == Some(',') {
        let saved = cursor.pos;
        cursor.pos += 1;
        cursor.skip_whitespace();
        if cursor.take_digits().is_empty() {
            cursor.pos = saved;
        } else {
            size_has_comma = true;
        }
    }
    match cursor.peek() {
        None => {}
        Some(c) if is_js_whitespace(c) => {}
        _ => return Err(UNRECOGNIZED.into()),
    }

    let uid = parse_js_decimal_digits(uid_digits);
    let gid = parse_js_decimal_digits(gid_digits);
    let size = if kind == 'b' || kind == 'c' {
        0.0
    } else if size_has_comma {
        f64::NAN
    } else {
        parse_js_decimal_digits(size_digits)
    };
    Ok(json!({
        "mode": mode,
        "uid": js_num_value(uid),
        "gid": js_num_value(gid),
        "size": js_num_value(size),
        "kind": kind.to_string(),
    }))
}

pub fn parse_directory_listing_data(result: &str) -> Result<Vec<Value>, String> {
    if result.is_empty() {
        return Ok(Vec::new());
    }
    let mut fields: Vec<&str> = result.split('\0').collect();
    if fields.len() % 2 != 1 || fields.pop() != Some("") {
        return Err("The SSH shell returned an incomplete directory listing.".into());
    }
    let mut items = Vec::with_capacity(fields.len() / 2);
    for index in (0..fields.len()).step_by(2) {
        let filename = fields[index];
        let longname = fields[index + 1];
        if filename.is_empty() || filename == "." || filename == ".." || filename.contains('/') {
            return Err(
                "The directory contains a name this SSH browser cannot safely represent.".into(),
            );
        }
        let attrs = parse_attributes_data(longname)?;
        items.push(json!({
            "filename": filename,
            "longname": longname,
            "attrs": attrs,
        }));
    }
    Ok(items)
}

fn js_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::Object(object) if object.len() == 1 => match object.get("$num")?.as_str()? {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            "-0" => Some(-0.0),
            _ => None,
        },
        _ => None,
    }
}

fn js_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(object) if object.len() == 1 => {
            let units: Vec<u16> = object
                .get("$utf16")?
                .as_array()?
                .iter()
                .map(|unit| u16::try_from(unit.as_u64()?).ok())
                .collect::<Option<_>>()?;
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn js_to_int32(value: f64) -> i32 {
    if !value.is_finite() || value == 0.0 {
        return 0;
    }
    let modulus = f64::from(0o7777 + 1);
    let modulo = value.trunc().rem_euclid(modulus);
    (modulo as i32) & 0o7777
}

pub fn normalize_chmod_mode(mode: &Value) -> Result<String, String> {
    if let Some(number) = js_number(mode) {
        let octal = js_to_int32(number) & 0o7777;
        return Ok(format!("{octal:o}"));
    }
    let Some(text) = js_string(mode) else {
        return Err("Invalid file permissions.".into());
    };
    if text.is_empty() || text.len() > 4 || !text.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return Err("Invalid file permissions.".into());
    }
    Ok(text)
}

pub fn parse_realpath_output(result: &str) -> Result<String, String> {
    if !result.starts_with('/') || !result.ends_with('\n') {
        return Err("The SSH shell returned an invalid directory path.".into());
    }
    Ok(result[..result.len() - 1].to_string())
}
