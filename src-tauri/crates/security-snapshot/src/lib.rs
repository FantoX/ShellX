use serde_json::{Map, Number, Value};
use std::cmp::Ordering;

const MAX_FINDINGS: usize = 300;
const THIRTY_DAYS_MS: f64 = 30.0 * 24.0 * 60.0 * 60.0 * 1000.0;
const SECURITY_CHECKS: [&str; 8] = [
    "identity",
    "listeners",
    "active-scan",
    "ssh",
    "packages",
    "firewall",
    "tls",
    "hardening",
];

fn undefined_marker() -> Value {
    let mut map = Map::new();
    map.insert("$undefined".into(), Value::Bool(true));
    Value::Object(map)
}

fn is_undefined(value: &Value) -> bool {
    matches!(
        value,
        Value::Object(object)
            if object.len() == 1
                && object.get("$undefined").and_then(Value::as_bool) == Some(true)
    )
}

fn is_nullish(value: &Value) -> bool {
    matches!(value, Value::Null) || is_undefined(value)
}

fn object_map(value: &Value) -> Option<&Map<String, Value>> {
    match value {
        Value::Object(object) => {
            if object.len() == 1
                && let Some(Value::Object(inner)) = object.get("$object")
            {
                Some(inner)
            } else {
                Some(object)
            }
        }
        _ => None,
    }
}

fn as_js_string_units(value: &Value) -> Option<Vec<u16>> {
    match value {
        Value::String(text) => Some(text.encode_utf16().collect()),
        Value::Object(object) if object.len() == 1 => {
            let Value::Array(items) = object.get("$utf16")? else {
                return None;
            };
            let mut units = Vec::with_capacity(items.len());
            for item in items {
                let number = item.as_u64()?;
                units.push(u16::try_from(number).ok()?);
            }
            Some(units)
        }
        _ => None,
    }
}

fn js_string_value(units: &[u16]) -> Value {
    match String::from_utf16(units) {
        Ok(text) => Value::String(text),
        Err(_) => {
            let mut map = Map::new();
            map.insert(
                "$utf16".into(),
                Value::Array(
                    units
                        .iter()
                        .map(|&unit| Value::Number(Number::from(u64::from(unit))))
                        .collect(),
                ),
            );
            Value::Object(map)
        }
    }
}

fn as_js_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::Object(object) if object.len() == 1 => {
            let text = object.get("$num")?.as_str()?;
            match text {
                "NaN" => Some(f64::NAN),
                "Infinity" => Some(f64::INFINITY),
                "-Infinity" => Some(f64::NEG_INFINITY),
                "-0" => Some(-0.0),
                _ => None,
            }
        }
        _ => None,
    }
}

fn number_value(number: f64) -> Value {
    if number.is_nan() {
        return json_num_marker("NaN");
    }
    if number.is_infinite() {
        return json_num_marker(if number > 0.0 {
            "Infinity"
        } else {
            "-Infinity"
        });
    }
    if number == 0.0 && number.is_sign_negative() {
        return json_num_marker("-0");
    }
    if number.fract() == 0.0 && number >= i64::MIN as f64 && number <= i64::MAX as f64 {
        return Value::Number(Number::from(number as i64));
    }
    Number::from_f64(number).map_or_else(undefined_marker, Value::Number)
}

fn json_num_marker(text: &str) -> Value {
    let mut map = Map::new();
    map.insert("$num".into(), Value::String(text.into()));
    Value::Object(map)
}

fn js_truthy(value: &Value) -> bool {
    if is_undefined(value) {
        return false;
    }
    if let Some(units) = as_js_string_units(value) {
        return !units.is_empty();
    }
    if let Some(number) = as_js_number(value) {
        return number != 0.0 && !number.is_nan();
    }
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) => true,
    }
}

fn js_number_to_string(number: f64) -> String {
    if number.is_nan() {
        return "NaN".into();
    }
    if number.is_infinite() {
        return if number > 0.0 {
            "Infinity"
        } else {
            "-Infinity"
        }
        .into();
    }
    if number == 0.0 {
        return "0".into();
    }
    if number.abs() >= 10f64.powi(21) || number.abs() < 10f64.powi(-6) {
        let text = format!("{number:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let exponent = exponent.parse::<i32>().unwrap_or(0);
        let sign = if exponent >= 0 { "+" } else { "" };
        return format!("{mantissa}e{sign}{exponent}");
    }
    format!("{number}")
}

fn js_to_string(value: &Value) -> Vec<u16> {
    if is_undefined(value) {
        return ascii_units("undefined");
    }
    if let Some(units) = as_js_string_units(value) {
        return units;
    }
    if let Some(number) = as_js_number(value) {
        return ascii_units(&js_number_to_string(number));
    }
    match value {
        Value::Null => ascii_units("null"),
        Value::Bool(true) => ascii_units("true"),
        Value::Bool(false) => ascii_units("false"),
        Value::Number(number) => number.as_f64().map_or_else(
            || ascii_units("NaN"),
            |n| ascii_units(&js_number_to_string(n)),
        ),
        Value::String(text) => text.encode_utf16().collect(),
        Value::Array(items) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(u16::from(b','));
                }
                if !matches!(item, Value::Null) && !is_undefined(item) {
                    out.extend(js_to_string(item));
                }
            }
            out
        }
        Value::Object(object) => {
            if let Some(Value::Object(inner)) = object.get("$object")
                && object.len() == 1
            {
                let _ = inner;
            }
            ascii_units("[object Object]")
        }
    }
}

fn get_prop_checked(value: &Value, key: &str) -> Result<Value, String> {
    match value {
        Value::Null => Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        )),
        _ if is_undefined(value) => Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        )),
        _ => {
            if let Some(object) = object_map(value) {
                Ok(object.get(key).cloned().unwrap_or_else(undefined_marker))
            } else {
                Ok(undefined_marker())
            }
        }
    }
}

fn get_prop_opt(value: &Value, key: &str) -> Value {
    if is_nullish(value) {
        return undefined_marker();
    }
    object_map(value)
        .and_then(|object| object.get(key).cloned())
        .unwrap_or_else(undefined_marker)
}

fn require_array_with_expr<'a>(
    value: &'a Value,
    reading: &str,
    expr: &str,
) -> Result<&'a Vec<Value>, String> {
    if let Value::Array(items) = value {
        return Ok(items);
    }
    if matches!(value, Value::Null) {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{reading}')"
        ));
    }
    if is_undefined(value) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{reading}')"
        ));
    }
    Err(format!("TypeError: {expr} is not a function"))
}

fn iterate_string_units(units: &[u16]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < units.len() {
        let unit = units[index];
        if (0xd800..=0xdbff).contains(&unit)
            && let Some(&next) = units.get(index + 1)
            && (0xdc00..=0xdfff).contains(&next)
        {
            out.push(js_string_value(&[unit, next]));
            index += 2;
            continue;
        }
        out.push(js_string_value(&[unit]));
        index += 1;
    }
    out
}

fn iterate_iterable(value: &Value, label: &str) -> Result<Vec<Value>, String> {
    if let Value::Array(items) = value {
        return Ok(items.clone());
    }
    if let Some(units) = as_js_string_units(value) {
        return Ok(iterate_string_units(&units));
    }
    Err(format!("TypeError: {label} is not iterable"))
}

fn spread_array(value: &Value, label: &str) -> Result<Vec<Value>, String> {
    iterate_iterable(value, label)
}

fn js_strict_eq(left: &Value, right: &Value) -> bool {
    if is_undefined(left) && is_undefined(right) {
        return true;
    }
    if matches!(left, Value::Null) && matches!(right, Value::Null) {
        return true;
    }
    if let (Some(left), Some(right)) = (as_js_string_units(left), as_js_string_units(right)) {
        return left == right;
    }
    if let (Some(left), Some(right)) = (as_js_number(left), as_js_number(right)) {
        return !left.is_nan() && !right.is_nan() && left == right;
    }
    match (left, right) {
        (Value::Bool(left), Value::Bool(right)) => left == right,
        _ => false,
    }
}

fn js_strict_eq_str(value: &Value, text: &str) -> bool {
    as_js_string_units(value).is_some_and(|units| units_eq_ascii(&units, text))
}

fn is_js_space_char(character: char) -> bool {
    (character.is_whitespace() && character != '\u{85}') || character == '\u{feff}'
}

fn parse_radix(digits: &str, radix: u32) -> f64 {
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|byte| byte < 128 && char::from(byte).is_digit(radix))
    {
        return f64::NAN;
    }
    let radix_f = f64::from(radix);
    let mut value = 0.0;
    for byte in digits.bytes() {
        let digit = char::from(byte).to_digit(radix).unwrap_or(0);
        value = value * radix_f + f64::from(digit);
    }
    value
}

fn string_to_number(text: &str) -> f64 {
    let trimmed = text.trim_matches(is_js_space_char);
    if trimmed.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(digits) = trimmed.strip_prefix(prefix) {
            return parse_radix(digits, radix);
        }
    }
    let (sign, unsigned) = match trimmed.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    if unsigned == "Infinity" {
        return sign * f64::INFINITY;
    }
    let bytes = unsigned.as_bytes();
    let digits = |index: &mut usize| {
        let start = *index;
        while *index < bytes.len() && bytes[*index].is_ascii_digit() {
            *index += 1;
        }
        *index - start
    };
    let mut index = 0;
    let int_digits = digits(&mut index);
    let mut frac_digits = 0;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        frac_digits = digits(&mut index);
    }
    if int_digits == 0 && frac_digits == 0 {
        return f64::NAN;
    }
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            index += 1;
        }
        if digits(&mut index) == 0 {
            return f64::NAN;
        }
    }
    if index != bytes.len() {
        return f64::NAN;
    }
    let normalized = if unsigned.ends_with('.') {
        format!("{unsigned}0")
    } else if unsigned.starts_with('.') {
        format!("0{unsigned}")
    } else {
        unsigned.to_string()
    };
    normalized
        .parse::<f64>()
        .map_or(f64::NAN, |value| sign * value)
}

fn to_number(value: &Value) -> f64 {
    if let Some(number) = as_js_number(value) {
        return number;
    }
    if is_undefined(value) {
        return f64::NAN;
    }
    if let Some(units) = as_js_string_units(value) {
        return String::from_utf16(&units).map_or(f64::NAN, |text| string_to_number(&text));
    }
    match value {
        Value::Null => 0.0,
        Value::Bool(true) => 1.0,
        Value::Bool(false) => 0.0,
        Value::Array(_) => {
            let text = js_to_string(value);
            String::from_utf16(&text).map_or(f64::NAN, |text| string_to_number(&text))
        }
        _ => f64::NAN,
    }
}

fn math_max_one(value: &Value) -> Value {
    let number = to_number(value);
    if number.is_nan() {
        number_value(f64::NAN)
    } else if number > 1.0 {
        number_value(number)
    } else {
        number_value(1.0)
    }
}

fn ascii_units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn units_eq_ascii(units: &[u16], text: &str) -> bool {
    units.len() == text.len()
        && units
            .iter()
            .zip(text.bytes())
            .all(|(&unit, byte)| unit == u16::from(byte))
}

fn is_js_whitespace_unit(unit: u16) -> bool {
    if matches!(unit, 9..=13 | 32) {
        return true;
    }
    matches!(
        char::from_u32(u32::from(unit)),
        Some(
            '\u{a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202f}'
                    | '\u{205f}'
                    | '\u{3000}'
                    | '\u{feff}'
        )
    )
}

fn is_line_terminator(unit: u16) -> bool {
    matches!(unit, 10 | 13 | 0x2028 | 0x2029)
}

fn is_evidence_control(unit: u16) -> bool {
    matches!(unit, 0..=8 | 11 | 12 | 14..=31 | 127)
}

fn normalize_text(units: &[u16], max_units: usize) -> Vec<u16> {
    let filtered: Vec<u16> = units
        .iter()
        .copied()
        .filter(|&unit| !is_evidence_control(unit))
        .collect();
    let start = filtered
        .iter()
        .position(|&unit| !is_js_whitespace_unit(unit))
        .unwrap_or(filtered.len());
    let end = filtered
        .iter()
        .rposition(|&unit| !is_js_whitespace_unit(unit))
        .map_or(start, |index| index + 1);
    let trimmed = &filtered[start..end];
    let end = trimmed.len().min(max_units);
    trimmed[..end].to_vec()
}

fn trim_js_whitespace(units: &[u16]) -> Vec<u16> {
    let start = units
        .iter()
        .position(|&unit| !is_js_whitespace_unit(unit))
        .unwrap_or(units.len());
    let end = units
        .iter()
        .rposition(|&unit| !is_js_whitespace_unit(unit))
        .map_or(start, |index| index + 1);
    units[start..end].to_vec()
}

fn js_lowercase(units: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    for item in char::decode_utf16(units.iter().copied()) {
        match item {
            Ok(character) => {
                for lower in character.to_lowercase() {
                    let mut buffer = [0u16; 2];
                    out.extend_from_slice(lower.encode_utf16(&mut buffer));
                }
            }
            Err(error) => out.push(error.unpaired_surrogate()),
        }
    }
    out
}

fn js_uppercase(units: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    for item in char::decode_utf16(units.iter().copied()) {
        match item {
            Ok(character) => {
                for upper in character.to_uppercase() {
                    let mut buffer = [0u16; 2];
                    out.extend_from_slice(upper.encode_utf16(&mut buffer));
                }
            }
            Err(error) => out.push(error.unpaired_surrogate()),
        }
    }
    out
}

fn normalize_id(units: &[u16]) -> String {
    let normalized = normalize_text(units, 120);
    let lowered = js_lowercase(&normalized);
    let mut out = Vec::new();
    let mut previous_non_alnum = false;
    for unit in lowered {
        let is_alnum = (0x61..=0x7a).contains(&unit) || (0x30..=0x39).contains(&unit);
        if is_alnum {
            out.push(u8::try_from(unit).unwrap_or(b'?') as char);
            previous_non_alnum = false;
        } else if !previous_non_alnum {
            out.push('-');
            previous_non_alnum = true;
        }
    }
    while out.first() == Some(&'-') {
        out.remove(0);
    }
    while out.last() == Some(&'-') {
        out.pop();
    }
    if out.is_empty() {
        "item".into()
    } else {
        out.into_iter().collect()
    }
}

fn string_method_units(value: &Value, method: &str, expr: &str) -> Result<Vec<u16>, String> {
    if let Some(units) = as_js_string_units(value) {
        return Ok(units);
    }
    if matches!(value, Value::Null) {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{method}')"
        ));
    }
    if is_undefined(value) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{method}')"
        ));
    }
    Err(format!("TypeError: {expr}.{method} is not a function"))
}

fn config_values(ssh_config: &[Value], key: &str) -> Result<Vec<Vec<u16>>, String> {
    let mut matching = Vec::new();
    for entry in ssh_config {
        let entry_key = get_prop_checked(entry, "key")?;
        if js_strict_eq_str(&entry_key, key) {
            matching.push(entry);
        }
    }
    let mut values = Vec::new();
    for entry in matching {
        let value = get_prop_checked(entry, "value")?;
        let units = match as_js_string_units(&value) {
            Some(units) => units,
            None => {
                if matches!(value, Value::Null) {
                    return Err(
                        "TypeError: Cannot read properties of null (reading 'toLowerCase')".into(),
                    );
                }
                if is_undefined(&value) {
                    return Err(
                        "TypeError: Cannot read properties of undefined (reading 'toLowerCase')"
                            .into(),
                    );
                }
                return Err("TypeError: entry.value.toLowerCase is not a function".into());
            }
        };
        let lowered = js_lowercase(&units);
        let trimmed = trim_js_whitespace(&lowered);
        if !trimmed.is_empty() {
            values.push(trimmed);
        }
    }
    Ok(values)
}

fn has_protocol_one(values: &[Vec<u16>]) -> bool {
    for value in values {
        let mut token = Vec::new();
        for &unit in value {
            if unit == u16::from(b',') || is_js_whitespace_unit(unit) {
                if units_eq_ascii(&token, "1") {
                    return true;
                }
                token.clear();
            } else {
                token.push(unit);
            }
        }
        if units_eq_ascii(&token, "1") {
            return true;
        }
    }
    false
}

// ---- Date.parse ---------------------------------------------------------------------------

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn valid_date_range(epoch_ms: f64) -> f64 {
    if epoch_ms.is_finite() && epoch_ms.abs() <= 8.64e15 {
        epoch_ms
    } else {
        f64::NAN
    }
}

fn build_epoch(
    (year, month, day): (i64, i64, i64),
    (hour, minute, second, millis): (i64, i64, i64, i64),
    offset_minutes: f64,
) -> f64 {
    let days = days_from_civil(year, month, day);
    let epoch = days as f64 * 86_400_000.0
        + hour as f64 * 3_600_000.0
        + minute as f64 * 60_000.0
        + second as f64 * 1_000.0
        + millis as f64
        + offset_minutes * 60_000.0;
    valid_date_range(epoch)
}

fn parse_digits(bytes: &[u8], index: &mut usize, count: usize) -> Option<i64> {
    if *index + count > bytes.len() {
        return None;
    }
    let slice = &bytes[*index..*index + count];
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = slice
        .iter()
        .fold(0i64, |total, byte| total * 10 + i64::from(byte - b'0'));
    *index += count;
    Some(value)
}

fn parse_iso_date(text: &str, timezone_offset_minutes: f64) -> Option<f64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut index = 0;
    let year = if bytes[0] == b'+' || bytes[0] == b'-' {
        let sign = if bytes[0] == b'-' { -1 } else { 1 };
        index = 1;
        parse_digits(bytes, &mut index, 6)? * sign
    } else {
        parse_digits(bytes, &mut index, 4)?
    };
    if index == bytes.len() {
        return Some(build_epoch((year, 1, 1), (0, 0, 0, 0), 0.0));
    }
    if bytes[index] != b'-' {
        return None;
    }
    index += 1;
    let month = parse_digits(bytes, &mut index, 2)?;
    let mut day = 1i64;
    if index < bytes.len() && bytes[index] == b'-' {
        index += 1;
        day = parse_digits(bytes, &mut index, 2)?;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Some(f64::NAN);
    }
    if index == bytes.len() {
        return Some(build_epoch((year, month, day), (0, 0, 0, 0), 0.0));
    }
    let separator = bytes[index];
    if !matches!(separator, b'T' | b't' | b' ') {
        return None;
    }
    index += 1;
    let hour = parse_digits(bytes, &mut index, 2)?;
    if index >= bytes.len() || bytes[index] != b':' {
        return Some(f64::NAN);
    }
    index += 1;
    let minute = parse_digits(bytes, &mut index, 2)?;
    let mut second = 0i64;
    let mut millis = 0i64;
    if index < bytes.len() && bytes[index] == b':' {
        index += 1;
        second = parse_digits(bytes, &mut index, 2)?;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return Some(f64::NAN);
        }
        let digits = &bytes[start..index.min(start + 3)];
        let mut value = 0i64;
        for &digit in digits {
            value = value * 10 + i64::from(digit - b'0');
        }
        for _ in digits.len()..3 {
            value *= 10;
        }
        millis = value;
    }
    if hour > 24 || minute > 59 || second > 59 || millis > 999 {
        return Some(f64::NAN);
    }
    if hour == 24 && (minute != 0 || second != 0 || millis != 0) {
        return Some(f64::NAN);
    }
    let mut offset = timezone_offset_minutes;
    let mut consumed_timezone_text = false;
    if separator == b' ' {
        let mut tz_index = index;
        while tz_index < bytes.len() && matches!(bytes[tz_index], b' ' | b'\t') {
            tz_index += 1;
        }
        let rest = &bytes[tz_index..];
        if rest.eq_ignore_ascii_case(b"gmt")
            || rest.eq_ignore_ascii_case(b"utc")
            || rest.eq_ignore_ascii_case(b"ut")
        {
            offset = 0.0;
            index = bytes.len();
            consumed_timezone_text = true;
        }
    }
    if !consumed_timezone_text && index < bytes.len() {
        match bytes[index] {
            b'Z' | b'z' => {
                index += 1;
                offset = 0.0;
            }
            b'+' | b'-' => {
                let sign = if bytes[index] == b'+' { 1 } else { -1 };
                index += 1;
                let offset_hour = parse_digits(bytes, &mut index, 2)?;
                let offset_minute;
                if index < bytes.len() && bytes[index] == b':' {
                    index += 1;
                    offset_minute = parse_digits(bytes, &mut index, 2)?;
                } else if index + 2 <= bytes.len()
                    && bytes[index].is_ascii_digit()
                    && bytes[index + 1].is_ascii_digit()
                {
                    offset_minute = parse_digits(bytes, &mut index, 2)?;
                } else {
                    return Some(f64::NAN);
                }
                if offset_hour > 23 || offset_minute > 59 {
                    return Some(f64::NAN);
                }
                offset = -sign as f64 * (offset_hour as f64 * 60.0 + offset_minute as f64);
            }
            _ => return Some(f64::NAN),
        }
    }
    if index != bytes.len() {
        return Some(f64::NAN);
    }
    if hour == 24 {
        let days = days_from_civil(year, month, day) + 1;
        let epoch = days as f64 * 86_400_000.0 + offset * 60_000.0;
        return Some(valid_date_range(epoch));
    }
    Some(build_epoch(
        (year, month, day),
        (hour, minute, second, millis),
        offset,
    ))
}

fn month_number(token: &str) -> Option<i64> {
    match token {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn is_weekday(token: &str) -> bool {
    matches!(
        token,
        "sun"
            | "sunday"
            | "mon"
            | "monday"
            | "tue"
            | "tues"
            | "tuesday"
            | "wed"
            | "wednesday"
            | "thu"
            | "thur"
            | "thurs"
            | "thursday"
            | "fri"
            | "friday"
            | "sat"
            | "saturday"
    )
}

fn parse_offset_token(token: &str) -> Option<f64> {
    if token == "z" {
        return Some(0.0);
    }
    let body = if let Some(rest) = token.strip_prefix("gmt") {
        rest
    } else if let Some(rest) = token.strip_prefix("utc") {
        rest
    } else if let Some(rest) = token.strip_prefix("ut") {
        rest
    } else {
        token
    };
    if body.is_empty() {
        return if matches!(token, "gmt" | "utc" | "ut" | "z") {
            Some(0.0)
        } else {
            None
        };
    }
    let bytes = body.as_bytes();
    if bytes.len() < 3 || !matches!(bytes[0], b'+' | b'-') {
        return match token {
            "est" => Some(300.0),
            "edt" => Some(240.0),
            "cst" => Some(360.0),
            "cdt" => Some(300.0),
            "mst" => Some(420.0),
            "mdt" => Some(360.0),
            "pst" => Some(480.0),
            "pdt" => Some(420.0),
            _ => None,
        };
    }
    let sign = if bytes[0] == b'+' { 1.0 } else { -1.0 };
    let rest = &body[1..];
    let (hour_text, minute_text) = if let Some((hour, minute)) = rest.split_once(':') {
        (hour, minute)
    } else if rest.len() == 4 {
        (&rest[..2], &rest[2..])
    } else if rest.len() == 2 {
        (rest, "0")
    } else {
        return None;
    };
    if !hour_text.bytes().all(|byte| byte.is_ascii_digit())
        || !minute_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let hour: i64 = hour_text.parse().ok()?;
    let minute: i64 = minute_text.parse().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(-sign * (hour as f64 * 60.0 + minute as f64))
}

fn parse_time_token(token: &str) -> Option<(i64, i64, i64, i64)> {
    let (body, meridiem) = if let Some(rest) = token.strip_suffix("am") {
        (rest, Some(false))
    } else if let Some(rest) = token.strip_suffix("pm") {
        (rest, Some(true))
    } else {
        (token, None)
    };
    let mut parts = body.split(':');
    let hour_text = parts.next()?;
    if hour_text.is_empty() || !hour_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut hour: i64 = hour_text.parse().ok()?;
    let minute_text = parts.next()?;
    if minute_text.is_empty() || !minute_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let minute: i64 = minute_text.parse().ok()?;
    let mut second = 0i64;
    let mut millis = 0i64;
    if let Some(second_text) = parts.next() {
        let (sec_text, frac_text) = second_text.split_once('.').unwrap_or((second_text, ""));
        if sec_text.is_empty() || !sec_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        second = sec_text.parse().ok()?;
        if !frac_text.is_empty() {
            if !frac_text.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let digits: Vec<u8> = frac_text.bytes().take(3).collect();
            let mut value = 0i64;
            for digit in digits {
                value = value * 10 + i64::from(digit - b'0');
            }
            let count = frac_text.bytes().take(3).count();
            for _ in count..3 {
                value *= 10;
            }
            millis = value;
        }
    }
    if parts.next().is_some() {
        return None;
    }
    if let Some(pm) = meridiem {
        if !(1..=12).contains(&hour) {
            return None;
        }
        if pm {
            if hour < 12 {
                hour += 12;
            }
        } else if hour == 12 {
            hour = 0;
        }
    }
    Some((hour, minute, second, millis))
}

fn parse_legacy_date(text: &str, timezone_offset_minutes: f64) -> f64 {
    let mut cleaned = String::with_capacity(text.len());
    let mut depth = 0i32;
    for character in text.chars() {
        if character == '(' {
            depth += 1;
        } else if character == ')' {
            depth = (depth - 1).max(0);
        } else if depth == 0 {
            cleaned.push(character);
        }
    }
    let normalized = cleaned.replace(',', " ");
    let tokens: Vec<String> = normalized
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    if tokens.is_empty() {
        return f64::NAN;
    }

    let mut month: Option<i64> = None;
    let mut day: Option<i64> = None;
    let mut year: Option<i64> = None;
    let mut hour = 0i64;
    let mut minute = 0i64;
    let mut second = 0i64;
    let mut millis = 0i64;
    let mut offset: Option<f64> = None;
    let mut numeric_positions: Vec<(usize, i64)> = Vec::new();
    let mut month_position: Option<usize> = None;
    let mut index = 0usize;
    while index < tokens.len() {
        let token = tokens[index].as_str();
        if token.is_empty() || is_weekday(token) {
            index += 1;
            continue;
        }
        if let Some(value) = month_number(token) {
            if month.is_some() {
                return f64::NAN;
            }
            month = Some(value);
            month_position = Some(index);
            index += 1;
            continue;
        }
        if token.contains(':') {
            let Some((h, m, s, ms)) = parse_time_token(token) else {
                return f64::NAN;
            };
            hour = h;
            minute = m;
            second = s;
            millis = ms;
            index += 1;
            let next = tokens.get(index).map(String::as_str);
            if matches!(next, Some("am" | "pm")) {
                let pm = next == Some("pm");
                if !(1..=12).contains(&hour) {
                    return f64::NAN;
                }
                if pm {
                    if hour < 12 {
                        hour += 12;
                    }
                } else if hour == 12 {
                    hour = 0;
                }
                index += 1;
            }
            continue;
        }
        if let Some(value) = parse_offset_token(token) {
            if offset.is_some() {
                return f64::NAN;
            }
            offset = Some(value);
            // A bare GMT/UTC may be followed by a separate offset token.
            if matches!(token, "gmt" | "utc" | "ut")
                && let Some(next) = tokens.get(index + 1)
                && let Some(value) = parse_offset_token(next)
                && !next.is_empty()
                && (next.starts_with('+') || next.starts_with('-'))
            {
                offset = Some(value);
                index += 1;
            }
            index += 1;
            continue;
        }
        if token.contains('/') || (token.contains('-') && !token.starts_with('-')) {
            let separator_char = if token.contains('/') { '/' } else { '-' };
            let parts: Vec<&str> = token.split(separator_char).collect();
            if parts.len() != 3
                || parts
                    .iter()
                    .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
            {
                return f64::NAN;
            }
            let values: Vec<i64> = parts.iter().filter_map(|part| part.parse().ok()).collect();
            if values.len() != 3 {
                return f64::NAN;
            }
            if values[0] > 31 || parts[0].len() >= 3 {
                year = Some(values[0]);
                month = Some(values[1]);
                day = Some(values[2]);
            } else {
                month = Some(values[0]);
                day = Some(values[1]);
                year = Some(values[2]);
            }
            index += 1;
            continue;
        }
        if token.bytes().all(|byte| byte.is_ascii_digit()) {
            let value: i64 = token
                .parse()
                .ok()
                .filter(|_| token.len() <= 6)
                .unwrap_or(i64::MAX);
            if value == i64::MAX {
                return f64::NAN;
            }
            numeric_positions.push((index, value));
            index += 1;
            continue;
        }
        return f64::NAN;
    }

    if month.is_some() && month_position.is_some() {
        let position = month_position.unwrap_or(0);
        let before: Vec<&(usize, i64)> = numeric_positions
            .iter()
            .filter(|(index, _)| *index < position)
            .collect();
        let after: Vec<&(usize, i64)> = numeric_positions
            .iter()
            .filter(|(index, _)| *index > position)
            .collect();
        if before.len() == 1 && after.len() == 1 {
            let before_value = before[0].1;
            let after_value = after[0].1;
            if before_value > 31 {
                year = Some(before_value);
                day = Some(after_value);
            } else {
                day = Some(before_value);
                year = Some(after_value);
            }
        } else if before.is_empty() && after.len() == 2 {
            day = Some(after[0].1);
            year = Some(after[1].1);
        } else if before.len() == 2 && after.is_empty() {
            year = Some(before[0].1);
            day = Some(before[1].1);
        } else if before.is_empty() && after.len() == 1 {
            let value = after[0].1;
            if value > 31 {
                year = Some(value);
                day = Some(1);
            } else {
                day = Some(value);
            }
        } else if before.len() == 1 && after.is_empty() {
            let value = before[0].1;
            if value > 31 {
                year = Some(value);
                day = Some(1);
            } else {
                day = Some(value);
            }
        }
        if year.is_some() && day.is_none() {
            day = Some(1);
        }
    }
    let (Some(month), Some(day)) = (month, day) else {
        return f64::NAN;
    };
    let Some(mut year) = year else {
        return f64::NAN;
    };
    if !(0..=9999).contains(&year) {
        return f64::NAN;
    }
    if year <= 49 {
        year += 2000;
    } else if year <= 99 {
        year += 1900;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return f64::NAN;
    }
    if hour > 24 || minute > 59 || second > 59 || millis > 999 {
        return f64::NAN;
    }
    if hour == 24 && (minute != 0 || second != 0 || millis != 0) {
        return f64::NAN;
    }
    let final_offset = offset.unwrap_or(timezone_offset_minutes);
    if hour == 24 {
        let days = days_from_civil(year, month, day) + 1;
        let epoch = days as f64 * 86_400_000.0 + final_offset * 60_000.0;
        return valid_date_range(epoch);
    }
    build_epoch(
        (year, month, day),
        (hour, minute, second, millis),
        final_offset,
    )
}

fn parse_js_date_units(units: &[u16], timezone_offset_minutes: f64) -> f64 {
    let trimmed = trim_js_whitespace(units);
    if trimmed.is_empty() {
        return f64::NAN;
    }
    let mut ascii = Vec::with_capacity(trimmed.len());
    for unit in trimmed {
        if unit > 127 {
            if is_js_whitespace_unit(unit) {
                ascii.push(u16::from(b' '));
            } else {
                return f64::NAN;
            }
        } else {
            ascii.push(unit);
        }
    }
    let Ok(text) = String::from_utf16(&ascii) else {
        return f64::NAN;
    };
    if let Some(value) = parse_iso_date(&text, timezone_offset_minutes) {
        return value;
    }
    parse_legacy_date(&text, timezone_offset_minutes)
}

fn parse_date_value(value: &Value, timezone_offset_minutes: f64) -> f64 {
    let units = js_to_string(value);
    parse_js_date_units(&units, timezone_offset_minutes)
}

// ---- risk, rules, service names -----------------------------------------------------------

struct PortRule {
    severity: &'static str,
    recommendation: &'static str,
}

fn port_rule(number: f64) -> Option<PortRule> {
    let (severity, recommendation) = match number as i64 {
        21 if number == 21.0 => (
            "high",
            "Replace FTP with SFTP/SSH or FTPS and restrict access to trusted networks.",
        ),
        23 if number == 23.0 => (
            "critical",
            "Disable Telnet and use SSH with modern authentication.",
        ),
        25 if number == 25.0 => (
            "medium",
            "Confirm relay restrictions, authentication, and abuse monitoring.",
        ),
        111 if number == 111.0 => (
            "high",
            "Restrict RPC services to trusted networks or disable them if not required.",
        ),
        139 if number == 139.0 => (
            "high",
            "Restrict SMB/NetBIOS to private management networks only.",
        ),
        445 if number == 445.0 => (
            "high",
            "Restrict SMB to trusted networks and enforce modern SMB signing/encryption policy.",
        ),
        1433 if number == 1433.0 => (
            "high",
            "Bind database services to private interfaces and require firewall allowlists.",
        ),
        1521 if number == 1521.0 => (
            "high",
            "Restrict database listeners to application networks and audit authentication policy.",
        ),
        2049 if number == 2049.0 => (
            "high",
            "Restrict NFS exports to trusted subnets and verify export permissions.",
        ),
        2375 if number == 2375.0 => (
            "critical",
            "Disable TCP Docker API or require mutual TLS on a private management interface.",
        ),
        2379 if number == 2379.0 => (
            "critical",
            "Restrict etcd to cluster control-plane networks and enforce client certificate authentication.",
        ),
        2380 if number == 2380.0 => (
            "critical",
            "Restrict etcd peer traffic to cluster members only.",
        ),
        3306 if number == 3306.0 => (
            "high",
            "Bind MySQL to private interfaces and require firewall allowlists.",
        ),
        5432 if number == 5432.0 => (
            "high",
            "Bind PostgreSQL to private interfaces and verify pg_hba.conf restrictions.",
        ),
        5900 if number == 5900.0 => (
            "high",
            "Disable direct VNC exposure or tunnel it through SSH/VPN with strong authentication.",
        ),
        5985 if number == 5985.0 => (
            "high",
            "Prefer WinRM over HTTPS and restrict management access to trusted networks.",
        ),
        5986 if number == 5986.0 => (
            "medium",
            "Restrict WinRM to management networks and verify certificate trust.",
        ),
        6379 if number == 6379.0 => (
            "critical",
            "Bind Redis to loopback/private interfaces and enforce authentication/TLS where supported.",
        ),
        6443 if number == 6443.0 => (
            "high",
            "Restrict Kubernetes API access to trusted control-plane and admin networks.",
        ),
        9200 if number == 9200.0 => (
            "high",
            "Restrict Elasticsearch HTTP access and enforce authentication/TLS.",
        ),
        11211 if number == 11211.0 => (
            "critical",
            "Bind Memcached to loopback/private networks and never expose it publicly.",
        ), // recorded-literal: port convention from riskyPortRules in security-scanner.ts
        27017 if number == 27017.0 => (
            "high",
            "Bind MongoDB to private networks and require authentication/TLS.",
        ), // recorded-literal: port convention from riskyPortRules in security-scanner.ts
        3389 if number == 3389.0 => (
            "high",
            "Place RDP behind VPN/bastion and enforce MFA, lockout, and patching policy.",
        ),
        _ => return None,
    };
    Some(PortRule {
        severity,
        recommendation,
    })
}

fn port_number(value: &Value) -> f64 {
    as_js_number(value).unwrap_or(f64::NAN)
}

fn get_port_rule(port: &Value, protocol: &Value) -> Option<PortRule> {
    let number = port_number(port);
    let qualifies = js_strict_eq_str(protocol, "tcp")
        || number == 111.0 && as_js_number(port).is_some()
        || number == 2049.0 && as_js_number(port).is_some()
        || number == 11211.0 && as_js_number(port).is_some();
    if !qualifies {
        return None;
    }
    as_js_number(port)?;
    port_rule(number)
}

fn is_common_http_port(port: &Value) -> bool {
    let Some(number) = as_js_number(port) else {
        return false;
    };
    [80.0, 8000.0, 8080.0, 8081.0, 8888.0].contains(&number)
}

fn escalate_for_exposure<'a>(severity: &'a str, exposure: &Value, environment: &Value) -> &'a str {
    let exposed =
        js_strict_eq_str(exposure, "public") || js_strict_eq_str(exposure, "all-interfaces");
    if exposed && severity == "high" {
        return "high";
    }
    if exposed && severity == "medium" && js_strict_eq_str(environment, "prod") {
        return "high";
    }
    severity
}

fn assess_port_risk(
    port: &Value,
    protocol: &Value,
    exposure: &Value,
    source: &Value,
    environment: &Value,
) -> &'static str {
    if js_strict_eq_str(exposure, "loopback") {
        return "info";
    }
    if let Some(rule) = get_port_rule(port, protocol) {
        if js_strict_eq_str(source, "active") || js_strict_eq_str(exposure, "unknown") {
            return "low";
        }
        let severity = if rule.severity == "critical" {
            "high"
        } else {
            rule.severity
        };
        return match escalate_for_exposure(severity, exposure, environment) {
            "high" => "high",
            "medium" => "medium",
            "low" => "low",
            "critical" => "critical",
            _ => "info",
        };
    }
    if js_strict_eq_str(source, "active") {
        return "info";
    }
    if js_strict_eq_str(protocol, "tcp") && is_common_http_port(port) {
        let exposed =
            js_strict_eq_str(exposure, "all-interfaces") || js_strict_eq_str(exposure, "public");
        return if js_strict_eq_str(environment, "prod") && exposed {
            "medium"
        } else {
            "low"
        };
    }
    if js_strict_eq_str(exposure, "all-interfaces") || js_strict_eq_str(exposure, "public") {
        "low"
    } else {
        "info"
    }
}

fn service_name(port: &Value, process: Option<&Value>) -> Vec<u16> {
    let known = match js_to_string(port).as_slice() {
        text if units_eq_ascii(text, "21") => Some("FTP"),
        text if units_eq_ascii(text, "22") => Some("SSH"),
        text if units_eq_ascii(text, "23") => Some("Telnet"),
        text if units_eq_ascii(text, "25") => Some("SMTP"),
        text if units_eq_ascii(text, "53") => Some("DNS"),
        text if units_eq_ascii(text, "80") => Some("HTTP"),
        text if units_eq_ascii(text, "110") => Some("POP3"),
        text if units_eq_ascii(text, "111") => Some("RPC portmapper"),
        text if units_eq_ascii(text, "123") => Some("NTP"),
        text if units_eq_ascii(text, "135") => Some("MS RPC"),
        text if units_eq_ascii(text, "139") => Some("NetBIOS"),
        text if units_eq_ascii(text, "143") => Some("IMAP"),
        text if units_eq_ascii(text, "443") => Some("HTTPS"),
        text if units_eq_ascii(text, "445") => Some("SMB"),
        text if units_eq_ascii(text, "465") => Some("SMTPS"),
        text if units_eq_ascii(text, "587") => Some("SMTP submission"),
        text if units_eq_ascii(text, "636") => Some("LDAPS"),
        text if units_eq_ascii(text, "1433") => Some("SQL Server"),
        text if units_eq_ascii(text, "1521") => Some("Oracle"),
        text if units_eq_ascii(text, "2049") => Some("NFS"),
        text if units_eq_ascii(text, "2375") => Some("Docker API"),
        text if units_eq_ascii(text, "2379") => Some("etcd"),
        text if units_eq_ascii(text, "2380") => Some("etcd peer"),
        text if units_eq_ascii(text, "3306") => Some("MySQL"),
        text if units_eq_ascii(text, "5432") => Some("PostgreSQL"),
        text if units_eq_ascii(text, "5672") => Some("AMQP"),
        text if units_eq_ascii(text, "5900") => Some("VNC"),
        text if units_eq_ascii(text, "5985") => Some("WinRM HTTP"),
        text if units_eq_ascii(text, "5986") => Some("WinRM HTTPS"),
        text if units_eq_ascii(text, "6379") => Some("Redis"),
        text if units_eq_ascii(text, "6443") => Some("Kubernetes API"),
        text if units_eq_ascii(text, "8080") => Some("HTTP alternate"),
        text if units_eq_ascii(text, "8443") => Some("HTTPS alternate"),
        text if units_eq_ascii(text, "9092") => Some("Kafka"),
        text if units_eq_ascii(text, "9200") => Some("Elasticsearch"),
        text if units_eq_ascii(text, "11211") => Some("Memcached"),
        text if units_eq_ascii(text, "27017") => Some("MongoDB"),
        text if units_eq_ascii(text, "3389") => Some("RDP"),
        _ => None,
    };
    if let Some(name) = known {
        return ascii_units(name);
    }
    let process_units = process
        .map(|value| {
            let units = js_to_string(value);
            normalize_text(&units, 80)
        })
        .unwrap_or_default();
    if !process_units.is_empty() {
        return process_units;
    }
    let mut out = ascii_units("Port ");
    out.extend(js_to_string(port));
    out
}

fn format_exposure(exposure: &Value) -> Vec<u16> {
    if js_strict_eq_str(exposure, "all-interfaces") {
        ascii_units("all interfaces")
    } else if js_strict_eq_str(exposure, "public") {
        ascii_units("a public address")
    } else if js_strict_eq_str(exposure, "private") {
        ascii_units("a non-public address")
    } else if js_strict_eq_str(exposure, "unknown") {
        ascii_units("an unclassified address")
    } else {
        ascii_units("loopback")
    }
}

// ---- findings -----------------------------------------------------------------------------

fn make_finding_value(
    severity: &str,
    category: &str,
    title: Vec<u16>,
    evidence: Value,
    recommendation: Vec<u16>,
    key: Vec<u16>,
    port_id: Value,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "id".into(),
        Value::String(format!("{category}-{}", normalize_id(&key))),
    );
    map.insert("severity".into(), Value::String(severity.into()));
    map.insert("category".into(), Value::String(category.into()));
    map.insert("title".into(), js_string_value(&title));
    map.insert("evidence".into(), evidence);
    map.insert("recommendation".into(), js_string_value(&recommendation));
    map.insert("portId".into(), port_id);
    Value::Object(map)
}

fn make_finding(
    severity: &str,
    category: &str,
    title: Vec<u16>,
    evidence: Vec<u16>,
    recommendation: Vec<u16>,
    key: Vec<u16>,
    port_id: Value,
) -> Value {
    make_finding_value(
        severity,
        category,
        title,
        js_string_value(&evidence),
        recommendation,
        key,
        port_id,
    )
}

fn add_port_finding(findings: &mut Vec<Value>, target: &Value, port: &Value) -> Result<(), String> {
    let exposure = get_prop_checked(port, "exposure")?;
    if js_strict_eq_str(&exposure, "loopback") {
        return Ok(());
    }
    let port_number_value = get_prop_checked(port, "port")?;
    let protocol = get_prop_checked(port, "protocol")?;
    let source = get_prop_checked(port, "source")?;
    let address = get_prop_checked(port, "address")?;
    let port_id = get_prop_checked(port, "id")?;
    let risk = get_prop_checked(port, "risk")?;
    let severity = as_js_string_units(&risk)
        .and_then(|units| String::from_utf16(&units).ok())
        .unwrap_or_else(|| "info".into());
    let rule = get_port_rule(&port_number_value, &protocol);
    let protocol_upper = js_uppercase(&string_method_units(
        &protocol,
        "toUpperCase",
        "port.protocol",
    )?);
    let mut endpoint = protocol_upper;
    endpoint.push(u16::from(b' '));
    endpoint.extend(js_to_string(&address));
    endpoint.push(u16::from(b':'));
    endpoint.extend(js_to_string(&port_number_value));
    let observed = if js_strict_eq_str(&source, "active") {
        let mut out = endpoint;
        out.extend(ascii_units(" responded to a probe from the SSH host. The service and external reachability were not verified."));
        out
    } else {
        let mut out = endpoint;
        out.extend(ascii_units(" is bound on "));
        out.extend(format_exposure(&exposure));
        out.extend(ascii_units(". External reachability was not verified."));
        out
    };
    if let Some(rule) = rule {
        let mut title = ascii_units("Review port ");
        title.extend(js_to_string(&port_number_value));
        title.extend(ascii_units(" ("));
        title.extend(service_name(&port_number_value, None));
        title.extend(ascii_units(" convention)"));
        let mut recommendation = ascii_units("Verify the service before assessing its controls. ");
        recommendation.extend(ascii_units(rule.recommendation));
        let mut key = ascii_units("port-");
        key.extend(js_to_string(&port_id));
        findings.push(make_finding(
            &severity,
            "service",
            title,
            observed,
            recommendation,
            key,
            port_id,
        ));
        return Ok(());
    }
    let environment = get_prop_checked(target, "environment")?;
    if js_strict_eq_str(&protocol, "tcp")
        && is_common_http_port(&port_number_value)
        && !js_strict_eq_str(&source, "active")
    {
        let mut evidence = observed;
        evidence.extend(ascii_units(
            " The HTTP protocol and TLS configuration were not established.",
        ));
        let mut key = ascii_units("common-http-");
        key.extend(js_to_string(&port_id));
        findings.push(make_finding(
            &severity,
            "service",
            ascii_units("Listener uses a common HTTP port"),
            evidence,
            ascii_units("Terminate TLS at this service or verify that the listener is only reachable through a trusted reverse proxy."),
            key,
            port_id,
        ));
        return Ok(());
    }
    if !js_strict_eq_str(&source, "active")
        && js_strict_eq_str(&exposure, "all-interfaces")
        && js_strict_eq_str(&environment, "prod")
    {
        let service = get_prop_checked(port, "service")?;
        let mut evidence = js_to_string(&service);
        evidence.extend(ascii_units(" listens on every interface at "));
        evidence.extend(js_uppercase(&string_method_units(
            &protocol,
            "toUpperCase",
            "port.protocol",
        )?));
        evidence.extend(ascii_units(" port "));
        evidence.extend(js_to_string(&port_number_value));
        evidence.push(u16::from(b'.'));
        let mut key = ascii_units("all-interface-");
        key.extend(js_to_string(&port_id));
        findings.push(make_finding(
            "low",
            "exposure",
            ascii_units("Production listener binds to all interfaces"),
            evidence,
            ascii_units("Confirm that this bind address is intentional and restricted by host firewall, security group, or load balancer policy."),
            key,
            port_id,
        ));
    }
    Ok(())
}

fn sshd_process(process: &Value) -> bool {
    let mut lowered = js_to_string(process);
    for unit in &mut lowered {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(unit) {
            *unit += 32;
        }
    }
    units_eq_ascii(&lowered, "sshd") || units_eq_ascii(&lowered, "sshd-session")
}

fn is_non_loopback_listener(port: &Value) -> bool {
    let source = get_prop_opt(port, "source");
    let exposure = get_prop_opt(port, "exposure");
    !js_strict_eq_str(&source, "active")
        && !js_strict_eq_str(&exposure, "loopback")
        && !js_strict_eq_str(&exposure, "unknown")
}

fn add_ssh_config_findings(
    findings: &mut Vec<Value>,
    target: &Value,
    evidence: &Value,
) -> Result<(), String> {
    let coverage = get_prop_checked(evidence, "coverage")?;
    let coverage_items = require_array_with_expr(&coverage, "find", "evidence.coverage.find")?;
    let mut ssh_status = undefined_marker();
    for entry in coverage_items {
        let check = get_prop_checked(entry, "check")?;
        if js_strict_eq_str(&check, "ssh") {
            ssh_status = get_prop_checked(entry, "status")?;
            break;
        }
    }
    let ssh_config_value = get_prop_checked(evidence, "sshConfig")?;
    if !js_strict_eq_str(&ssh_status, "collected") {
        let length = if let Value::Array(items) = &ssh_config_value {
            items.len()
        } else if let Some(units) = as_js_string_units(&ssh_config_value) {
            units.len()
        } else {
            match get_prop_checked(&ssh_config_value, "length")? {
                Value::Number(number) => number.as_f64().unwrap_or(0.0) as usize,
                Value::String(text) => text.encode_utf16().count(),
                _ => 0,
            }
        };
        if length > 0 {
            findings.push(make_finding(
                "info",
                "ssh",
                ascii_units("Effective SSH settings could not be read"),
                ascii_units("Readable SSH declarations are available. Includes, conditional rules, and runtime overrides may change the result."),
                ascii_units("Review the effective server configuration under your usual administration workflow."),
                ascii_units("ssh-config-unverified"),
                undefined_marker(),
            ));
        }
        return Ok(());
    }
    let ssh_config_items = require_array_with_expr(&ssh_config_value, "filter", "config.filter")?;
    let ports_value = get_prop_checked(evidence, "ports")?;
    let ports = require_array_with_expr(&ports_value, "map", "evidence.ports.map")?;
    let ssh_port_value = get_prop_checked(target, "sshPort")?;
    let ssh_port = if is_nullish(&ssh_port_value) {
        number_value(22.0)
    } else {
        ssh_port_value
    };
    let mut has_ssh_port = false;
    for port in ports {
        let protocol = get_prop_checked(port, "protocol")?;
        let source = get_prop_checked(port, "source")?;
        if !js_strict_eq_str(&protocol, "tcp") || js_strict_eq_str(&source, "active") {
            continue;
        }
        let port_number = get_prop_checked(port, "port")?;
        let process_value = get_prop_checked(port, "process")?;
        let process = if is_nullish(&process_value) {
            Value::String(String::new())
        } else {
            process_value
        };
        if (js_strict_eq(&port_number, &ssh_port) || sshd_process(&process))
            && is_non_loopback_listener(port)
        {
            has_ssh_port = true;
            break;
        }
    }
    let environment = get_prop_checked(target, "environment")?;
    let prod = js_strict_eq_str(&environment, "prod");
    let root_login = config_values(ssh_config_items, "permitrootlogin")?;
    let password_auth = config_values(ssh_config_items, "passwordauthentication")?;
    if root_login.iter().any(|value| units_eq_ascii(value, "yes")) {
        findings.push(make_finding(
            if prod { "high" } else { "medium" },
            "ssh",
            ascii_units("SSH baseline permits root login"),
            ascii_units("OpenSSH reports PermitRootLogin=yes for its default configuration context."),
            ascii_units("Disable direct root login and require named users with sudo escalation and audit trails."),
            ascii_units("ssh-permit-root-login"),
            undefined_marker(),
        ));
    }
    let empty_passwords = config_values(ssh_config_items, "permitemptypasswords")?;
    if empty_passwords
        .iter()
        .any(|value| units_eq_ascii(value, "yes"))
    {
        findings.push(make_finding(
            if password_auth
                .iter()
                .any(|value| units_eq_ascii(value, "yes"))
            {
                "high"
            } else {
                "medium"
            },
            "ssh",
            ascii_units("SSH baseline permits empty passwords"),
            ascii_units(
                "OpenSSH reports PermitEmptyPasswords=yes. Account passwords were not inspected.",
            ),
            ascii_units("Review authentication policy and disable empty passwords."),
            ascii_units("ssh-empty-passwords"),
            undefined_marker(),
        ));
    }
    if password_auth
        .iter()
        .any(|value| units_eq_ascii(value, "yes"))
        && has_ssh_port
    {
        findings.push(make_finding(
            if prod { "medium" } else { "low" },
            "ssh",
            ascii_units("Password-based SSH authentication is enabled"),
            ascii_units("OpenSSH reports PasswordAuthentication=yes and an SSH listener was observed beyond loopback."),
            ascii_units("Prefer key-based authentication, MFA-capable bastions, or short-lived certificates for administrative SSH."),
            ascii_units("ssh-password-auth"),
            undefined_marker(),
        ));
    }
    let protocol = config_values(ssh_config_items, "protocol")?;
    if has_protocol_one(&protocol) {
        findings.push(make_finding(
            "high",
            "ssh",
            ascii_units("Legacy SSH protocol 1 is allowed"),
            ascii_units("The effective baseline lists SSH protocol 1."),
            ascii_units("Disable SSH protocol 1 immediately and verify that only modern SSH protocol 2 clients are accepted."),
            ascii_units("ssh-protocol-one"),
            undefined_marker(),
        ));
    }
    let max_auth_tries = config_values(ssh_config_items, "maxauthtries")?
        .into_iter()
        .map(|units| String::from_utf16(&units).map_or(f64::NAN, |text| string_to_number(&text)))
        .find(|count| count.is_finite() && count.trunc() == *count && *count > 6.0);
    if let Some(max_auth_tries) = max_auth_tries {
        let mut evidence = ascii_units("OpenSSH reports MaxAuthTries=");
        evidence.extend(ascii_units(&js_number_to_string(max_auth_tries)));
        evidence.push(u16::from(b'.'));
        findings.push(make_finding(
            "low",
            "ssh",
            ascii_units("SSH permits more than six authentication attempts per connection"),
            evidence,
            ascii_units("Review this limit alongside your login and access policies."),
            ascii_units("ssh-max-auth-tries"),
            undefined_marker(),
        ));
    }
    Ok(())
}

fn add_firewall_findings(
    findings: &mut Vec<Value>,
    target: &Value,
    evidence: &Value,
) -> Result<(), String> {
    let firewall_value = get_prop_checked(evidence, "firewall")?;
    let firewall_is_empty = if let Value::Array(items) = &firewall_value {
        items.is_empty()
    } else if matches!(firewall_value, Value::Null) {
        return Err("TypeError: Cannot read properties of null (reading 'length')".into());
    } else if is_undefined(&firewall_value) {
        return Err("TypeError: Cannot read properties of undefined (reading 'length')".into());
    } else if let Some(units) = as_js_string_units(&firewall_value) {
        units.is_empty()
    } else {
        match get_prop_opt(&firewall_value, "length") {
            Value::Number(number) => number.as_f64() == Some(0.0),
            Value::String(text) => text.is_empty(),
            Value::Array(items) => items.is_empty(),
            _ => false,
        }
    };
    if firewall_is_empty {
        findings.push(make_finding(
            "info",
            "firewall",
            ascii_units("Firewall state could not be confirmed"),
            ascii_units("No compatible firewall collector produced a definitive state."),
            ascii_units("Verify host firewall and upstream security-group policy before treating exposed services as intentionally reachable."),
            ascii_units("firewall-unconfirmed"),
            undefined_marker(),
        ));
        return Ok(());
    }
    let firewall_items = iterate_iterable(&firewall_value, "evidence.firewall")?;
    let environment = get_prop_checked(target, "environment")?;
    let prod = js_strict_eq_str(&environment, "prod");
    let any_enabled = firewall_items
        .iter()
        .any(|item| js_strict_eq_str(&get_prop_opt(item, "state"), "enabled"));
    for signal in &firewall_items {
        let state = get_prop_checked(signal, "state")?;
        if !js_strict_eq_str(&state, "disabled") {
            continue;
        }
        let name_value = get_prop_checked(signal, "name")?;
        let name_units = string_method_units(&name_value, "startsWith", "signal.name")?;
        let detail_value = get_prop_checked(signal, "detail")?;
        let is_windows = name_units.len() >= 8 && units_eq_ascii(&name_units[..8], "windows-");
        let severity = if any_enabled || is_windows {
            "low"
        } else if prod {
            "medium"
        } else {
            "low"
        };
        let mut evidence_units = name_units.clone();
        evidence_units.extend(ascii_units(": "));
        evidence_units.extend(js_to_string(&detail_value));
        let mut key = ascii_units("firewall-disabled-");
        key.extend(ascii_units(&normalize_id(&name_units)));
        findings.push(make_finding(
            severity,
            "firewall",
            ascii_units("A firewall control reported disabled"),
            evidence_units,
            ascii_units("Enable host firewall policy or confirm equivalent network controls are enforced outside the server."),
            key,
            undefined_marker(),
        ));
    }
    Ok(())
}

fn add_package_findings(
    findings: &mut Vec<Value>,
    target: &Value,
    evidence: &Value,
) -> Result<(), String> {
    let updates_value = get_prop_checked(evidence, "packageUpdates")?;
    let updates =
        require_array_with_expr(&updates_value, "filter", "evidence.packageUpdates.filter")?;
    let mut security_count = 0usize;
    for update in updates {
        let security = get_prop_checked(update, "security")?;
        if js_truthy(&security) {
            security_count += 1;
        }
    }
    let environment = get_prop_checked(target, "environment")?;
    let prod = js_strict_eq_str(&environment, "prod");
    if security_count > 0 {
        let mut evidence_units = ascii_units(&security_count.to_string());
        evidence_units.extend(ascii_units(" security-related package update"));
        if security_count != 1 {
            evidence_units.push(u16::from(b's'));
        }
        evidence_units.extend(ascii_units(" detected."));
        findings.push(make_finding(
            if prod { "high" } else { "medium" },
            "packages",
            ascii_units("Security package updates are pending"),
            evidence_units,
            ascii_units("Schedule patching through the normal change window and re-scan after updates are applied."),
            ascii_units("packages-security-updates"),
            undefined_marker(),
        ));
    } else if !updates.is_empty() {
        let mut evidence_units = ascii_units(&updates.len().to_string());
        evidence_units.extend(ascii_units(" package update"));
        if updates.len() != 1 {
            evidence_units.push(u16::from(b's'));
        }
        evidence_units.extend(ascii_units(" detected."));
        findings.push(make_finding(
            "low",
            "packages",
            ascii_units("Package updates are pending"),
            evidence_units,
            ascii_units(
                "Review pending updates and apply them through the approved maintenance workflow.",
            ),
            ascii_units("packages-general-updates"),
            undefined_marker(),
        ));
    }
    Ok(())
}

fn add_tls_findings(
    findings: &mut Vec<Value>,
    evidence: &Value,
    now: f64,
    timezone_offset_minutes: f64,
) -> Result<(), String> {
    let tls_value = get_prop_checked(evidence, "tls")?;
    let tls = iterate_iterable(&tls_value, "evidence.tls")?;
    for signal in &tls {
        let port_value = get_prop_checked(signal, "port")?;
        let valid_value = get_prop_checked(signal, "valid")?;
        let warning_value = get_prop_checked(signal, "warning")?;
        let not_before_value = get_prop_checked(signal, "notBefore")?;
        let not_after_value = get_prop_checked(signal, "notAfter")?;
        let not_before = if js_truthy(&not_before_value) {
            parse_date_value(&not_before_value, timezone_offset_minutes)
        } else {
            f64::NAN
        };
        let not_after = if js_truthy(&not_after_value) {
            parse_date_value(&not_after_value, timezone_offset_minutes)
        } else {
            f64::NAN
        };
        if !js_truthy(&valid_value) || js_truthy(&warning_value) || !not_after.is_finite() {
            let evidence_value = if !is_nullish(&warning_value) {
                warning_value.clone()
            } else {
                let mut out =
                    ascii_units("The collector did not return a readable expiry date on port ");
                out.extend(js_to_string(&port_value));
                out.push(u16::from(b'.'));
                js_string_value(&out)
            };
            let mut key = ascii_units("tls-invalid-");
            key.extend(js_to_string(&port_value));
            findings.push(make_finding_value(
                "info",
                "tls",
                ascii_units("TLS certificate dates could not be assessed"),
                evidence_value,
                ascii_units(
                    "Check the certificate presented to clients using the service hostname.",
                ),
                key,
                undefined_marker(),
            ));
            continue;
        }
        let port_units = js_to_string(&port_value);
        if not_after <= now {
            let mut evidence_units = ascii_units("The certificate sampled on localhost port ");
            evidence_units.extend(port_units.clone());
            evidence_units.extend(ascii_units(" expired at "));
            evidence_units.extend(js_to_string(&not_after_value));
            evidence_units.push(u16::from(b'.'));
            let mut key = ascii_units("tls-expired-");
            key.extend(port_units.clone());
            findings.push(make_finding(
                "high",
                "tls",
                ascii_units("TLS certificate is expired"),
                evidence_units,
                ascii_units("Renew and deploy the certificate, then restart or reload the affected listener."),
                key,
                undefined_marker(),
            ));
        } else if not_before > now {
            let mut evidence_units = ascii_units("The certificate sampled on localhost port ");
            evidence_units.extend(port_units.clone());
            evidence_units.extend(ascii_units(" starts at "));
            evidence_units.extend(js_to_string(&not_before_value));
            evidence_units.push(u16::from(b'.'));
            let mut key = ascii_units("tls-future-");
            key.extend(port_units.clone());
            findings.push(make_finding(
                "high",
                "tls",
                ascii_units("TLS certificate is not yet valid"),
                evidence_units,
                ascii_units(
                    "Verify the server clock and the validity period of the deployed certificate.",
                ),
                key,
                undefined_marker(),
            ));
        } else if not_after - now <= THIRTY_DAYS_MS {
            let mut evidence_units = ascii_units("The certificate sampled on localhost port ");
            evidence_units.extend(port_units.clone());
            evidence_units.extend(ascii_units(" expires at "));
            evidence_units.extend(js_to_string(&not_after_value));
            evidence_units.push(u16::from(b'.'));
            let mut key = ascii_units("tls-expiring-");
            key.extend(port_units);
            findings.push(make_finding(
                "medium",
                "tls",
                ascii_units("TLS certificate expires soon"),
                evidence_units,
                ascii_units(
                    "Renew the certificate before expiry and verify automated renewal coverage.",
                ),
                key,
                undefined_marker(),
            ));
        }
    }
    Ok(())
}

fn add_hardening_findings(findings: &mut Vec<Value>, evidence: &Value) -> Result<(), String> {
    let checks: [(&str, &str, &str, &str); 3] = [
        (
            "kernel.randomize_va_space",
            "medium",
            "Linux address-space randomization is off",
            "Review enabling ASLR for the host and verify compatibility with its workloads.",
        ),
        (
            "kernel.dmesg_restrict",
            "low",
            "Linux kernel log access is unrestricted by dmesg_restrict",
            "Review whether unprivileged users need access to the kernel log.",
        ),
        (
            "kernel.yama.ptrace_scope",
            "low",
            "Yama process tracing uses its least restrictive mode",
            "Review stricter tracing controls against debugging and service requirements.",
        ),
    ];
    let hardening_value = get_prop_checked(evidence, "hardening")?;
    let hardening = require_array_with_expr(&hardening_value, "find", "evidence.hardening.find")?;
    for (key, severity, title, recommendation) in checks {
        let mut found = false;
        for entry in hardening {
            let entry_key = get_prop_checked(entry, "key")?;
            let entry_value = get_prop_checked(entry, "value")?;
            if js_strict_eq_str(&entry_key, key) && js_strict_eq_str(&entry_value, "0") {
                found = true;
                break;
            }
        }
        if found {
            let mut evidence_units = ascii_units(key);
            evidence_units.extend(ascii_units("=0 was read from the Linux kernel."));
            findings.push(make_finding(
                severity,
                "hardening",
                ascii_units(title),
                evidence_units,
                ascii_units(recommendation),
                ascii_units(key),
                undefined_marker(),
            ));
        }
    }
    Ok(())
}

fn unit_is_word(unit: u16) -> bool {
    matches!(unit, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f)
}

fn find_units(haystack: &[u16], needle: &[u16], start: usize) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() || haystack.len() - start < needle.len() {
        return None;
    }
    (start..=haystack.len() - needle.len())
        .find(|&index| &haystack[index..index + needle.len()] == needle)
}

fn unit_boundary_before(units: &[u16], index: usize) -> bool {
    let previous = if index == 0 {
        false
    } else {
        unit_is_word(units[index - 1])
    };
    let current = units.get(index).is_some_and(|&unit| unit_is_word(unit));
    previous != current
}

fn unit_boundary_after(units: &[u16], end: usize) -> bool {
    let previous = end > 0 && units.get(end - 1).is_some_and(|&unit| unit_is_word(unit));
    let current = units.get(end).is_some_and(|&unit| unit_is_word(unit));
    previous != current
}

fn skip_space_run(units: &[u16], mut index: usize) -> Option<usize> {
    let start = index;
    while index < units.len() && is_js_whitespace_unit(units[index]) {
        index += 1;
    }
    if index > start { Some(index) } else { None }
}

fn match_prefixed_version(os: &[u16], prefix: &str, versions: &[&str]) -> bool {
    let needle = ascii_units(prefix);
    let mut search = 0usize;
    while let Some(at) = find_units(os, &needle, search) {
        let after = at + needle.len();
        if let Some(position) = skip_space_run(os, after) {
            for version in versions {
                let version_units = ascii_units(version);
                if os.get(position..position + version_units.len())
                    == Some(version_units.as_slice())
                {
                    let end = position + version_units.len();
                    if unit_boundary_after(os, end) {
                        return true;
                    }
                }
            }
        }
        search = at + 1;
    }
    false
}

fn match_centered_version(os: &[u16], phrase: &str, versions: &[&str]) -> bool {
    let needle = ascii_units(phrase);
    let mut search = 0usize;
    while let Some(at) = find_units(os, &needle, search) {
        let end = at + needle.len();
        if unit_boundary_before(os, at) && unit_boundary_after(os, end) {
            let mut line_end = end;
            while line_end < os.len() && !is_line_terminator(os[line_end]) {
                line_end += 1;
            }
            for version in versions {
                let version_units = ascii_units(version);
                let mut scan = end;
                while scan + version_units.len() <= line_end {
                    if unit_boundary_before(os, scan)
                        && &os[scan..scan + version_units.len()] == version_units.as_slice()
                        && unit_boundary_after(os, scan + version_units.len())
                    {
                        return true;
                    }
                    scan += 1;
                }
            }
        }
        search = at + 1;
    }
    false
}

fn add_os_lifecycle_findings(
    findings: &mut Vec<Value>,
    target: &Value,
    evidence: &Value,
) -> Result<(), String> {
    let identity = get_prop_checked(evidence, "identity")?;
    let os_name_value = get_prop_checked(&identity, "osName")?;
    let os_name_units = if is_nullish(&os_name_value) {
        Vec::new()
    } else {
        match as_js_string_units(&os_name_value) {
            Some(units) => units,
            None => {
                return Err(
                    "TypeError: (evidence.identity.osName ?? \"\").toLowerCase is not a function"
                        .into(),
                );
            }
        }
    };
    let os = js_lowercase(&os_name_units);
    let environment = get_prop_checked(target, "environment")?;
    let prod = js_strict_eq_str(&environment, "prod");
    let matched = if match_prefixed_version(&os, "ubuntu", &["14.04", "16.04", "18.04"]) {
        Some(("high", "Ubuntu release appears outside standard support"))
    } else if match_prefixed_version(&os, "ubuntu", &["20.04"]) {
        Some((
            if prod { "medium" } else { "low" },
            "Ubuntu 20.04 requires lifecycle verification",
        ))
    } else if match_prefixed_version(&os, "debian", &["gnu/linux"]) && {
        // Debian requires whitespace + gnu/linux + whitespace + version.
        let mut matched_debian = false;
        let prefix = ascii_units("debian");
        let mut search = 0usize;
        while let Some(at) = find_units(&os, &prefix, search) {
            if let Some(after_debian) = skip_space_run(&os, at + prefix.len()) {
                let gnu = ascii_units("gnu/linux");
                if os.get(after_debian..after_debian + gnu.len()) == Some(gnu.as_slice())
                    && let Some(version_at) = skip_space_run(&os, after_debian + gnu.len())
                {
                    for version in ["8", "9", "10"] {
                        let version_units = ascii_units(version);
                        if os.get(version_at..version_at + version_units.len())
                            == Some(version_units.as_slice())
                            && unit_boundary_after(&os, version_at + version_units.len())
                        {
                            matched_debian = true;
                        }
                    }
                }
            }
            search = at + 1;
        }
        matched_debian
    } {
        Some(("high", "Debian release appears legacy"))
    } else if match_centered_version(&os, "centos", &["6", "7", "8"]) {
        Some(("high", "CentOS release appears legacy"))
    } else if match_centered_version(&os, "red hat enterprise linux", &["6", "7"]) {
        Some((
            if prod { "medium" } else { "low" },
            "RHEL lifecycle should be verified",
        ))
    } else if match_centered_version(&os, "windows server", &["2012"]) {
        Some(("high", "Windows Server 2012 family appears legacy"))
    } else {
        None
    };
    let Some((severity, title)) = matched else {
        return Ok(());
    };
    let evidence_units = if is_nullish(&os_name_value) {
        ascii_units("Remote OS release was detected as legacy or near lifecycle boundary.")
    } else {
        js_to_string(&os_name_value)
    };
    let mut key = ascii_units("os-lifecycle-");
    key.extend(normalize_id(&ascii_units(title)).encode_utf16());
    findings.push(make_finding(
        severity,
        "os",
        ascii_units(title),
        evidence_units,
        ascii_units("Verify vendor support status, extended support coverage, and upgrade or migration plan."),
        key,
        undefined_marker(),
    ));
    Ok(())
}

const ASCII_COLLATION_ORDER: [u16; 128] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
    31, 127, 9, 10, 11, 12, 13, 32, 95, 45, 44, 59, 58, 33, 63, 46, 39, 34, 40, 41, 91, 93, 123,
    125, 64, 42, 47, 92, 38, 35, 37, 96, 94, 43, 60, 61, 62, 124, 126, 36, 48, 49, 50, 51, 52, 53,
    54, 55, 56, 57, 97, 65, 98, 66, 99, 67, 100, 68, 101, 69, 102, 70, 103, 71, 104, 72, 105, 73,
    106, 74, 107, 75, 108, 76, 109, 77, 110, 78, 111, 79, 112, 80, 113, 81, 114, 82, 115, 83, 116,
    84, 117, 85, 118, 86, 119, 87, 120, 88, 121, 89, 122, 90,
];

fn collation_primary(unit: u16) -> u32 {
    let mapped = if (65..=90).contains(&unit) {
        unit + 32
    } else {
        unit
    };
    ASCII_COLLATION_ORDER
        .iter()
        .position(|&item| item == mapped)
        .map_or(1000 + u32::from(unit), |index| index as u32)
}

fn collation_tertiary(unit: u16) -> u8 {
    u8::from((65..=90).contains(&unit))
}

fn locale_compare_units(left: &[u16], right: &[u16]) -> Ordering {
    let length = left.len().max(right.len());
    for index in 0..length {
        let left_unit = left.get(index).copied();
        let right_unit = right.get(index).copied();
        match (left_unit, right_unit) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(left_unit), Some(right_unit)) => {
                let left_weight = collation_primary(left_unit);
                let right_weight = collation_primary(right_unit);
                if left_weight != right_weight {
                    return left_weight.cmp(&right_weight);
                }
            }
        }
    }
    for (&left_unit, &right_unit) in left.iter().zip(right.iter()) {
        let left_weight = collation_tertiary(left_unit);
        let right_weight = collation_tertiary(right_unit);
        if left_weight != right_weight {
            return left_weight.cmp(&right_weight);
        }
    }
    Ordering::Equal
}

fn severity_rank(severity: &str) -> i64 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

fn unique_findings(values: Vec<Value>) -> Vec<Value> {
    let mut result: Vec<Value> = Vec::new();
    let mut ids: Vec<Value> = Vec::new();
    for value in values {
        let id = get_prop_opt(&value, "id");
        if let Some(index) = ids.iter().position(|existing| js_strict_eq(existing, &id)) {
            result[index] = value;
        } else {
            ids.push(id);
            result.push(value);
        }
    }
    result
}

fn analyze_evidence(
    target: &Value,
    evidence: &Value,
    now: f64,
    timezone_offset_minutes: f64,
) -> Result<Vec<Value>, String> {
    let mut findings: Vec<Value> = Vec::new();
    let ports_value = get_prop_checked(evidence, "ports")?;
    let ports = require_array_with_expr(&ports_value, "map", "evidence.ports.map")?;
    for port in ports {
        add_port_finding(&mut findings, target, port)?;
    }
    add_ssh_config_findings(&mut findings, target, evidence)?;
    add_firewall_findings(&mut findings, target, evidence)?;
    add_package_findings(&mut findings, target, evidence)?;
    add_tls_findings(&mut findings, evidence, now, timezone_offset_minutes)?;
    add_hardening_findings(&mut findings, evidence)?;
    add_os_lifecycle_findings(&mut findings, target, evidence)?;
    let mut unique = unique_findings(findings);
    unique.sort_by(|left, right| {
        let left_severity = get_prop_opt(left, "severity");
        let right_severity = get_prop_opt(right, "severity");
        let left_rank = as_js_string_units(&left_severity)
            .and_then(|units| String::from_utf16(&units).ok())
            .map_or(1, |text| severity_rank(&text));
        let right_rank = as_js_string_units(&right_severity)
            .and_then(|units| String::from_utf16(&units).ok())
            .map_or(1, |text| severity_rank(&text));
        let rank_order = right_rank.cmp(&left_rank);
        if rank_order != Ordering::Equal {
            return rank_order;
        }
        let left_title = js_to_string(&get_prop_opt(left, "title"));
        let right_title = js_to_string(&get_prop_opt(right, "title"));
        locale_compare_units(&left_title, &right_title)
    });
    unique.truncate(MAX_FINDINGS);
    Ok(unique)
}

fn summary_of(ports: &[Value], findings: &[Value]) -> Value {
    let mut open_ports = 0i64;
    let mut exposed_ports = 0i64;
    for port in ports {
        open_ports += 1;
        if is_non_loopback_listener(port) {
            exposed_ports += 1;
        }
    }
    let mut counts = [0i64; 5];
    for value in findings {
        let severity = get_prop_opt(value, "severity");
        let index = if js_strict_eq_str(&severity, "critical") {
            0
        } else if js_strict_eq_str(&severity, "high") {
            1
        } else if js_strict_eq_str(&severity, "medium") {
            2
        } else if js_strict_eq_str(&severity, "low") {
            3
        } else {
            4
        };
        counts[index] += 1;
    }
    let mut map = Map::new();
    map.insert("openPorts".into(), Value::Number(Number::from(open_ports)));
    map.insert(
        "exposedPorts".into(),
        Value::Number(Number::from(exposed_ports)),
    );
    map.insert("critical".into(), Value::Number(Number::from(counts[0])));
    map.insert("high".into(), Value::Number(Number::from(counts[1])));
    map.insert("medium".into(), Value::Number(Number::from(counts[2])));
    map.insert("low".into(), Value::Number(Number::from(counts[3])));
    map.insert("info".into(), Value::Number(Number::from(counts[4])));
    Value::Object(map)
}

fn default_coverage() -> Value {
    Value::Array(
        SECURITY_CHECKS
            .iter()
            .map(|&check| {
                let mut map = Map::new();
                map.insert("check".into(), Value::String(check.into()));
                map.insert("status".into(), Value::String("unavailable".into()));
                Value::Object(map)
            })
            .collect(),
    )
}

fn evidence_field_or_empty(
    evidence_nullish: bool,
    evidence: &Value,
    key: &str,
) -> Result<Value, String> {
    if evidence_nullish {
        return Ok(Value::Array(Vec::new()));
    }
    let value = get_prop_checked(evidence, key)?;
    if is_nullish(&value) {
        Ok(Value::Array(Vec::new()))
    } else {
        Ok(value)
    }
}

fn identity_field(evidence_nullish: bool, evidence: &Value, key: &str) -> Result<Value, String> {
    if evidence_nullish {
        return Ok(undefined_marker());
    }
    let identity = get_prop_checked(evidence, "identity")?;
    if matches!(identity, Value::Null) {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        ));
    }
    if is_undefined(&identity) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        ));
    }
    Ok(get_prop_opt(&identity, key))
}

fn build_target(
    scanned_at: &Value,
    now: f64,
    timezone_offset_minutes: f64,
    target: &Value,
) -> Result<Value, String> {
    let evidence = get_prop_checked(target, "evidence")?;
    let evidence_nullish = is_nullish(&evidence);
    let mut ports: Vec<Value> = Vec::new();
    if !evidence_nullish {
        let ports_value = get_prop_checked(&evidence, "ports")?;
        let port_items = require_array_with_expr(&ports_value, "map", "evidence?.ports.map")?;
        let environment = get_prop_checked(target, "environment")?;
        for port in port_items {
            let number = get_prop_checked(port, "port")?;
            let protocol = get_prop_checked(port, "protocol")?;
            let exposure = get_prop_checked(port, "exposure")?;
            let source = get_prop_checked(port, "source")?;
            let risk = assess_port_risk(&number, &protocol, &exposure, &source, &environment);
            let mut map = object_map(port).cloned().unwrap_or_default();
            map.insert("risk".into(), Value::String(risk.into()));
            ports.push(Value::Object(map));
        }
    }
    let findings = if js_truthy(&evidence) {
        let mut analysis_evidence = object_map(&evidence).cloned().unwrap_or_default();
        analysis_evidence.insert("ports".into(), Value::Array(ports.clone()));
        analyze_evidence(
            target,
            &Value::Object(analysis_evidence),
            now,
            timezone_offset_minutes,
        )?
    } else {
        Vec::new()
    };
    let target_summary = summary_of(&ports, &findings);
    let coverage = if evidence_nullish {
        default_coverage()
    } else {
        let value = get_prop_checked(&evidence, "coverage")?;
        if is_nullish(&value) {
            default_coverage()
        } else {
            value
        }
    };
    let target_status = get_prop_checked(target, "status")?;
    let status = if js_strict_eq_str(&target_status, "ready") {
        let coverage_items = require_array_with_expr(&coverage, "some", "coverage.some")?;
        let mut has_partial_or_unavailable = false;
        for entry in coverage_items {
            let status = get_prop_checked(entry, "status")?;
            if js_strict_eq_str(&status, "partial") || js_strict_eq_str(&status, "unavailable") {
                has_partial_or_unavailable = true;
                break;
            }
        }
        if has_partial_or_unavailable {
            Value::String("partial".into())
        } else {
            target_status
        }
    } else {
        target_status
    };
    let hostname_value = identity_field(evidence_nullish, &evidence, "hostname")?;
    let host_value = get_prop_checked(target, "host")?;
    let hostname = if js_truthy(&hostname_value) {
        hostname_value
    } else {
        host_value
    };
    let os_name = identity_field(evidence_nullish, &evidence, "osName")?;
    let kernel = identity_field(evidence_nullish, &evidence, "kernel")?;
    let architecture = identity_field(evidence_nullish, &evidence, "architecture")?;
    let mut warnings: Vec<Value> = Vec::new();
    let target_warnings_value = get_prop_checked(target, "warnings")?;
    warnings.extend(spread_array(&target_warnings_value, "target.warnings")?);
    if !evidence_nullish {
        let evidence_warnings = get_prop_checked(&evidence, "warnings")?;
        if !is_nullish(&evidence_warnings) {
            warnings.extend(spread_array(&evidence_warnings, "evidence?.warnings")?);
        }
    }
    let duration_ms = math_max_one(&get_prop_checked(target, "durationMs")?);
    let package_updates = evidence_field_or_empty(evidence_nullish, &evidence, "packageUpdates")?;
    let firewall = evidence_field_or_empty(evidence_nullish, &evidence, "firewall")?;
    let tls = evidence_field_or_empty(evidence_nullish, &evidence, "tls")?;
    let ssh_config = evidence_field_or_empty(evidence_nullish, &evidence, "sshConfig")?;
    let hardening = evidence_field_or_empty(evidence_nullish, &evidence, "hardening")?;
    let mut map = Map::new();
    map.insert("id".into(), get_prop_checked(target, "id")?);
    map.insert(
        "connectionId".into(),
        get_prop_checked(target, "connectionId")?,
    );
    map.insert("sessionId".into(), get_prop_checked(target, "sessionId")?);
    map.insert(
        "sessionName".into(),
        get_prop_checked(target, "sessionName")?,
    );
    map.insert("host".into(), get_prop_checked(target, "host")?);
    map.insert("hostname".into(), hostname);
    map.insert("username".into(), get_prop_checked(target, "username")?);
    map.insert(
        "environment".into(),
        get_prop_checked(target, "environment")?,
    );
    map.insert("status".into(), status);
    map.insert("osName".into(), os_name);
    map.insert("kernel".into(), kernel);
    map.insert("architecture".into(), architecture);
    map.insert("scannedAt".into(), scanned_at.clone());
    map.insert("durationMs".into(), duration_ms);
    map.insert("ports".into(), Value::Array(ports));
    map.insert("findings".into(), Value::Array(findings));
    map.insert("packageUpdates".into(), package_updates);
    map.insert("firewall".into(), firewall);
    map.insert("tls".into(), tls);
    map.insert("sshConfig".into(), ssh_config);
    map.insert("hardening".into(), hardening);
    map.insert("coverage".into(), coverage);
    map.insert("warnings".into(), Value::Array(warnings));
    map.insert("summary".into(), target_summary);
    Ok(Value::Object(map))
}

pub fn build_security_scan_snapshot_values(args: &[Value]) -> Result<Value, String> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or_else(undefined_marker);
    let id = arg(0);
    let scanned_at = arg(1);
    let duration_ms = arg(2);
    let mode = arg(3);
    let evidence_targets = arg(4);
    let warnings = arg(5);
    let now_ms = arg(6);
    let timezone_offset_minutes = arg(7);

    let target_items = require_array_with_expr(&evidence_targets, "map", "evidenceTargets.map")?;
    let warning_items = if is_undefined(&warnings) {
        Vec::new()
    } else {
        require_array_with_expr(&warnings, "length", "warnings")?.clone()
    };
    let timezone_offset = to_number(&timezone_offset_minutes);
    let scanned_at_ms = parse_date_value(&scanned_at, timezone_offset);
    let now = if scanned_at_ms.is_finite() {
        scanned_at_ms
    } else {
        to_number(&now_ms)
    };
    let mut targets = Vec::with_capacity(target_items.len());
    for target in target_items {
        targets.push(build_target(&scanned_at, now, timezone_offset, target)?);
    }
    let mut summary_map = Map::new();
    summary_map.insert(
        "targets".into(),
        Value::Number(Number::from(targets.len() as i64)),
    );
    let scanned_targets = targets
        .iter()
        .filter(|target| !js_strict_eq_str(&get_prop_opt(target, "status"), "error"))
        .count() as i64;
    summary_map.insert(
        "scannedTargets".into(),
        Value::Number(Number::from(scanned_targets)),
    );
    let mut open_ports = 0i64;
    let mut exposed_ports = 0i64;
    let mut critical = 0i64;
    let mut high = 0i64;
    let mut medium = 0i64;
    let mut low = 0i64;
    let mut info = 0i64;
    let mut package_updates = 0i64;
    let mut security_updates = 0i64;
    let mut warning_count = warning_items.len() as i64;
    for target in &targets {
        let summary = get_prop_opt(target, "summary");
        let int_of = |key: &str| -> i64 {
            as_js_number(&get_prop_opt(&summary, key)).map_or(0, |number| number as i64)
        };
        open_ports += int_of("openPorts");
        exposed_ports += int_of("exposedPorts");
        critical += int_of("critical");
        high += int_of("high");
        medium += int_of("medium");
        low += int_of("low");
        info += int_of("info");
        let updates = get_prop_opt(target, "packageUpdates");
        if let Value::Array(items) = updates {
            package_updates += items.len() as i64;
            for update in &items {
                let security = get_prop_checked(update, "security")?;
                if js_truthy(&security) {
                    security_updates += 1;
                }
            }
        }
        let target_warnings = get_prop_opt(target, "warnings");
        if let Value::Array(items) = target_warnings {
            warning_count += items.len() as i64;
        }
    }
    summary_map.insert("openPorts".into(), Value::Number(Number::from(open_ports)));
    summary_map.insert(
        "exposedPorts".into(),
        Value::Number(Number::from(exposed_ports)),
    );
    summary_map.insert("critical".into(), Value::Number(Number::from(critical)));
    summary_map.insert("high".into(), Value::Number(Number::from(high)));
    summary_map.insert("medium".into(), Value::Number(Number::from(medium)));
    summary_map.insert("low".into(), Value::Number(Number::from(low)));
    summary_map.insert("info".into(), Value::Number(Number::from(info)));
    summary_map.insert(
        "packageUpdates".into(),
        Value::Number(Number::from(package_updates)),
    );
    summary_map.insert(
        "securityUpdates".into(),
        Value::Number(Number::from(security_updates)),
    );
    summary_map.insert(
        "warnings".into(),
        Value::Number(Number::from(warning_count)),
    );

    let mut all_warnings: Vec<Value> = warning_items.clone();
    for target in &targets {
        let session_name = get_prop_opt(target, "sessionName");
        let target_warnings = get_prop_opt(target, "warnings");
        if let Value::Array(items) = target_warnings {
            for warning in items {
                let mut text = js_to_string(&session_name);
                text.extend(ascii_units(": "));
                text.extend(js_to_string(&warning));
                all_warnings.push(js_string_value(&text));
            }
        }
    }

    let mut map = Map::new();
    map.insert("id".into(), id);
    map.insert("scannedAt".into(), scanned_at);
    map.insert("durationMs".into(), math_max_one(&duration_ms));
    map.insert("mode".into(), mode);
    map.insert("targets".into(), Value::Array(targets));
    map.insert("summary".into(), Value::Object(summary_map));
    map.insert("warnings".into(), Value::Array(all_warnings));
    Ok(Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn date_parser_matches_common_js_formats() {
        assert_eq!(
            parse_js_date_units(&ascii_units("2026-06-16T10:00:00.000Z"), -330.0),
            1_781_604_000_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("Jan  1 00:00:00 2024 GMT"), -330.0),
            1_704_067_200_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("Jan 1 2024"), -330.0),
            1_704_047_400_000.0
        );
        assert!(parse_js_date_units(&ascii_units("not-a-date"), -330.0).is_nan());
        assert_eq!(
            parse_js_date_units(&ascii_units("2026-02-30"), -330.0),
            1_772_409_600_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("2040-01-01 00:00:00 GMT"), -330.0),
            2_208_988_800_000.0
        );
        assert!(parse_js_date_units(&ascii_units("2040-01-01T00:00:00+05"), -330.0).is_nan());
        assert_eq!(
            parse_js_date_units(&ascii_units("2024-1-1"), -330.0),
            1_704_047_400_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("Jan 1 2024 00:00:00 Z"), -330.0),
            1_704_067_200_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("Jan\u{a0}1 2024 10:00:00 GMT"), -330.0),
            1_704_103_200_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("Jan 2024"), -330.0),
            1_704_047_400_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("2024 Jan 1"), -330.0),
            1_704_047_400_000.0
        );
        assert_eq!(
            parse_js_date_units(&ascii_units("2024-01-01 GMT"), -330.0),
            1_704_067_200_000.0
        );
    }

    #[test]
    fn builds_snapshot_with_findings_and_key_order() {
        let args = vec![
            json!("scan"),
            json!("2026-06-16T10:00:00.000Z"),
            json!(12),
            json!("standard"),
            json!([{
                "id": "s1", "connectionId": "c1", "sessionId": "s1", "sessionName": "Prod",
                "host": "10.0.0.5", "username": "ops", "environment": "prod", "status": "ready",
                "warnings": ["offline warning"], "durationMs": 5,
                "evidence": {
                    "identity": {"hostname": "prod-1", "osName": "Ubuntu 20.04.6 LTS"},
                    "ports": [{"id": "tcp:0.0.0.0:6379:redis:1", "protocol": "tcp", "address": "0.0.0.0", "port": 6379, "service": "Redis", "source": "listener", "exposure": "all-interfaces", "risk": "info"}],
                    "sshConfig": [{"key": "permitrootlogin", "value": "yes"}],
                    "hardening": [{"key": "kernel.randomize_va_space", "value": "0"}],
                    "coverage": [{"check": "ssh", "status": "collected", "source": "sshd -T"}],
                    "packageManagers": ["apt"],
                    "packageUpdates": [{"manager": "apt", "name": "openssl", "security": true}],
                    "firewall": [{"name": "ufw", "state": "disabled", "detail": "inactive"}],
                    "tls": [{"port": 443, "subject": "CN=a", "issuer": "CN=ca", "notBefore": "Jan 1 00:00:00 2025 GMT", "notAfter": "Jan 1 00:00:00 2026 GMT", "valid": true}],
                    "warnings": []
                }
            }]),
            json!(["top warning"]),
            json!(1_781_604_000_000.0),
            json!(-330.0),
        ];
        let snapshot = build_security_scan_snapshot_values(&args).expect("snapshot");
        assert_eq!(snapshot["id"], json!("scan"));
        assert_eq!(snapshot["durationMs"], json!(12));
        assert_eq!(snapshot["summary"]["openPorts"], json!(1));
        assert_eq!(snapshot["summary"]["warnings"], json!(2));
        assert_eq!(snapshot["targets"][0]["hostname"], json!("prod-1"));
        assert_eq!(snapshot["targets"][0]["status"], json!("ready"));
        assert_eq!(
            snapshot["targets"][0]["findings"][0]["severity"],
            json!("high")
        );
        assert_eq!(
            snapshot
                .as_object()
                .map(|map| map.keys().cloned().collect::<Vec<_>>()),
            Some(vec![
                "id".into(),
                "scannedAt".into(),
                "durationMs".into(),
                "mode".into(),
                "targets".into(),
                "summary".into(),
                "warnings".into()
            ])
        );
    }

    #[test]
    fn reproduces_malformed_shape_errors() {
        let base = |target: Value| {
            vec![
                json!("err"),
                json!("2026-06-16T10:00:00.000Z"),
                json!(1),
                json!("quick"),
                json!([target]),
                json!([]),
                json!(0),
                json!(-330),
            ]
        };
        let error = build_security_scan_snapshot_values(&base(Value::Null)).unwrap_err();
        assert_eq!(
            error,
            "TypeError: Cannot read properties of null (reading 'evidence')"
        );
        let error = build_security_scan_snapshot_values(&base(json!({
            "id": "x", "connectionId": "c", "sessionId": "s", "sessionName": "S", "host": "h",
            "username": "u", "environment": "dev", "status": "ready", "durationMs": 1
        })))
        .unwrap_err();
        assert_eq!(error, "TypeError: target.warnings is not iterable");
    }
}
