use serde_json::{Map, Number, Value};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::str::FromStr;

const SECTION_MARKER: &str = "__SHELLX_SECURITY_SECTION__:";
const STATUS_MARKER: &str = "__SHELLX_SECURITY_STATUS__:";
const MAX_PORTS: usize = 4_000;
const MAX_PACKAGE_UPDATES: usize = 1_000;
const MAX_FIREWALL_SIGNALS: usize = 80;
const MAX_TLS_SIGNALS: usize = 80;
const MAX_PORT_NUMBER: f64 = u16::MAX as f64;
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
const HARDENING_KEYS: [&str; 3] = [
    "kernel.randomize_va_space",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
];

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

fn undefined_marker() -> Value {
    let mut map = Map::new();
    map.insert("$undefined".into(), Value::Bool(true));
    Value::Object(map)
}

fn is_undefined_marker(value: &Value) -> bool {
    matches!(
        value,
        Value::Object(object)
            if object.len() == 1
                && object.get("$undefined").and_then(Value::as_bool) == Some(true)
    )
}

fn js_truthy(value: &Value) -> bool {
    if is_undefined_marker(value) {
        return false;
    }
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number
            .as_f64()
            .is_some_and(|number| number != 0.0 && !number.is_nan()),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) => true,
        Value::Object(object) => {
            if object.len() == 1
                && let Some(units) = as_js_string_units(value)
            {
                return !units.is_empty();
            }
            true
        }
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

fn starts_with_ascii(units: &[u16], text: &str) -> bool {
    units.len() >= text.len()
        && units
            .iter()
            .zip(text.bytes())
            .all(|(&unit, byte)| unit == u16::from(byte))
}

fn contains_ascii_case_insensitive(haystack: &[u16], needle: &[u16]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let lower = |unit: u16| {
        if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
            unit + 32
        } else {
            unit
        }
    };
    let expected: Vec<u16> = needle.iter().map(|&unit| lower(unit)).collect();
    haystack.windows(expected.len()).any(|window| {
        window
            .iter()
            .map(|&unit| lower(unit))
            .eq(expected.iter().copied())
    })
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

fn js_lowercase_units(units: &[u16]) -> Vec<u16> {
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

fn normalize_config_key(units: &[u16]) -> String {
    let lowered = js_lowercase_units(&normalize_text(units, 120));
    let mut out = String::new();
    for unit in lowered {
        let allowed = matches!(unit, 0x61..=0x7a | 0x30..=0x39 | 0x5f | 0x2e | 0x2d);
        if allowed && let Ok(byte) = u8::try_from(unit) {
            out.push(char::from(byte));
        }
    }
    out
}

fn split_units(units: &[u16], separator: u16) -> Vec<&[u16]> {
    units.split(|&unit| unit == separator).collect()
}

fn join_fields(fields: &[&[u16]], start: usize) -> Vec<u16> {
    let mut out = Vec::new();
    for (index, field) in fields.iter().enumerate().skip(start) {
        if index > start {
            out.push(u16::from(b' '));
        }
        out.extend_from_slice(field);
    }
    out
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
    u64::from_str_radix(digits, radix).map_or(f64::INFINITY, |value| value as f64)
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

fn units_to_number(units: &[u16]) -> f64 {
    String::from_utf16(units).map_or(f64::NAN, |text| string_to_number(&text))
}

fn is_integer(value: f64) -> bool {
    value.is_finite() && value.trunc() == value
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

fn number_from_f64(value: f64) -> Value {
    if value.fract() == 0.0 && value >= i64::MIN as f64 && value <= i64::MAX as f64 {
        return Value::Number(Number::from(value as i64));
    }
    Number::from_f64(value).map_or(Value::Null, Value::Number)
}

fn is_ipv4_str(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            let bytes = part.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 3
                && bytes.iter().all(u8::is_ascii_digit)
                && !(bytes.len() > 1 && bytes[0] == b'0')
                && part.parse::<u32>().is_ok_and(|value| value <= 255)
        })
}

fn ipv6_groups(parts: &[&str], groups: &mut usize, ipv4_at_end: bool) -> bool {
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return false;
        }
        if part.contains('.') {
            if !(ipv4_at_end && index + 1 == parts.len()) || !is_ipv4_str(part) {
                return false;
            }
            *groups += 2;
        } else if (1..=4).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            *groups += 1;
        } else {
            return false;
        }
    }
    true
}

fn ipv6_parts(part: &str) -> Vec<&str> {
    if part.is_empty() {
        Vec::new()
    } else {
        part.split(':').collect()
    }
}

fn is_ipv6_str(text: &str) -> bool {
    let (address, zone) = match text.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (text, None),
    };
    if let Some(zone) = zone
        && (zone.is_empty()
            || !zone
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':')))
    {
        return false;
    }
    if address.is_empty() {
        return false;
    }
    if let Some((left, right)) = address.split_once("::") {
        if right.contains("::") {
            return false;
        }
        let mut groups = 0;
        ipv6_groups(&ipv6_parts(left), &mut groups, false)
            && ipv6_groups(&ipv6_parts(right), &mut groups, true)
            && groups <= 7
    } else {
        let chunks = ipv6_parts(address);
        let mut groups = 0;
        ipv6_groups(&chunks, &mut groups, true) && groups == 8
    }
}

fn ascii_text(units: &[u16]) -> Option<String> {
    let bytes: Option<Vec<u8>> = units.iter().map(|&unit| u8::try_from(unit).ok()).collect();
    String::from_utf8(bytes?).ok()
}

fn is_ip_from_str(text: &str) -> u8 {
    if is_ipv4_str(text) {
        4
    } else if is_ipv6_str(text) {
        6
    } else {
        0
    }
}

fn is_ip_units(units: &[u16]) -> u8 {
    ascii_text(units).map_or(0, |text| is_ip_from_str(&text))
}

fn is_zone_char(unit: u16) -> bool {
    matches!(
        unit,
        0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a | 0x5f | 0x2e | 0x2d
    )
}

fn normalize_address_units(units: &[u16]) -> Vec<u16> {
    let normalized = normalize_text(units, 500);
    let len = normalized.len();
    let stripped = if len >= 2
        && normalized[0] == u16::from(b'[')
        && normalized[len - 1] == u16::from(b']')
        && !normalized[1..len - 1]
            .iter()
            .any(|&unit| is_line_terminator(unit))
    {
        normalized[1..len - 1].to_vec()
    } else {
        normalized
    };
    let mut zone_at = None;
    for index in 0..stripped.len() {
        if stripped[index] == u16::from(b'%') {
            let suffix = &stripped[index + 1..];
            if !suffix.is_empty() && suffix.iter().all(|&unit| is_zone_char(unit)) {
                zone_at = Some(index);
                break;
            }
        }
    }
    let address = match zone_at {
        Some(index) => stripped[..index].to_vec(),
        None => stripped,
    };
    if let Some(text) = ascii_text(&address)
        && is_ipv6_str(&text)
        && let Ok(parsed) = Ipv6Addr::from_str(&text)
    {
        let segments = parsed.segments();
        if segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
            let high = segments[6];
            let low = segments[7];
            return ascii_units(&format!(
                "{}.{}.{}.{}",
                high >> 8,
                high & 255,
                low >> 8,
                low & 255
            ));
        }
        return ascii_units(&parsed.to_string());
    }
    address
}

fn classify_exposure_units(address: &[u16]) -> Vec<u16> {
    let normalized = normalize_address_units(address);
    let lowered = js_lowercase_units(&normalized);
    if units_eq_ascii(&lowered, "*")
        || units_eq_ascii(&lowered, "0.0.0.0")
        || units_eq_ascii(&lowered, "::")
    {
        return ascii_units("all-interfaces");
    }
    if units_eq_ascii(&lowered, "localhost") || units_eq_ascii(&lowered, "::1") {
        return ascii_units("loopback");
    }
    let Some(text) = ascii_text(&lowered) else {
        return ascii_units("unknown");
    };
    let ip_version = is_ip_from_str(&text);
    if ip_version == 4 {
        let octets: Vec<u32> = text
            .split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0))
            .collect();
        if let [first, second, third, _] = octets.as_slice() {
            if *first == 127 {
                return ascii_units("loopback");
            }
            if *first == 10
                || (*first == 172 && (16..=31).contains(second))
                || (*first == 192 && *second == 168)
                || (*first == 169 && *second == 254)
                || (*first == 100 && (64..=127).contains(second))
            {
                return ascii_units("private");
            }
            if *first == 0
                || *first >= 224
                || (*first == 192 && *second == 0 && *third == 2)
                || (*first == 198 && *second == 51 && *third == 100)
                || (*first == 203 && *second == 0 && *third == 113)
            {
                return ascii_units("unknown");
            }
            return ascii_units("public");
        }
    }
    if ip_version == 6 {
        if text.starts_with("fc")
            || text.starts_with("fd")
            || text.starts_with("fe8")
            || text.starts_with("fe9")
            || text.starts_with("fea")
            || text.starts_with("feb")
        {
            return ascii_units("private");
        }
        if (text.starts_with('2') || text.starts_with('3')) && !text.starts_with("2001:db8:") {
            return ascii_units("public");
        }
    }
    ascii_units("unknown")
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
    let mut index = 0;
    loop {
        match (left.get(index), right.get(index)) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&left_unit), Some(&right_unit)) => {
                let left_weight = collation_primary(left_unit);
                let right_weight = collation_primary(right_unit);
                if left_weight != right_weight {
                    return left_weight.cmp(&right_weight);
                }
            }
        }
        index += 1;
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

fn grouped_integer(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, character) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(character);
    }
    out
}

fn is_security_section(value: &[u16]) -> Option<usize> {
    SECURITY_CHECKS
        .iter()
        .position(|&check| units_eq_ascii(value, check))
}

fn normalize_protocol(value: &[u16]) -> Option<&'static str> {
    let lowered = js_lowercase_units(value);
    if starts_with_ascii(&lowered, "tcp") {
        return Some("tcp");
    }
    if starts_with_ascii(&lowered, "udp") {
        return Some("udp");
    }
    None
}

fn extract_process(value: &[u16]) -> Option<ExtractedProcess> {
    let normalized = normalize_text(value, 500);
    if normalized.is_empty() || units_eq_ascii(&normalized, "-") || units_eq_ascii(&normalized, "*")
    {
        return None;
    }
    let ss_name = find_ss_name(&normalized);
    let ss_pid = find_ss_pid(&normalized);
    let slash = find_slash_process(&normalized);
    let windows = find_windows_process(&normalized);
    let chosen_name = ss_name
        .or_else(|| slash.as_ref().map(|(_, name)| name.clone()))
        .or_else(|| windows.as_ref().map(|(name, _)| name.clone()))
        .unwrap_or_else(|| {
            if starts_with_ascii(&normalized, "users:") {
                normalized[6..].to_vec()
            } else {
                normalized.clone()
            }
        });
    let name_units = normalize_text(&chosen_name, 80);
    let name = if name_units.is_empty() {
        None
    } else {
        Some(name_units)
    };
    let pid_units = ss_pid
        .or_else(|| slash.as_ref().map(|(pid, _)| pid.clone()))
        .or_else(|| windows.as_ref().map(|(_, pid)| pid.clone()));
    let pid_number = pid_units
        .as_ref()
        .map_or(f64::NAN, |units| units_to_number(units));
    let pid = if is_integer(pid_number) && pid_number > 0.0 {
        Some(pid_number)
    } else {
        None
    };
    Some(ExtractedProcess { name, pid })
}

struct ExtractedProcess {
    name: Option<Vec<u16>>,
    pid: Option<f64>,
}

fn find_ss_name(units: &[u16]) -> Option<Vec<u16>> {
    let mut index = 0;
    while index + 3 <= units.len() {
        if units[index] == u16::from(b'(')
            && units[index + 1] == u16::from(b'(')
            && units[index + 2] == u16::from(b'"')
        {
            let start = index + 3;
            let mut end = start;
            while end < units.len() && units[end] != u16::from(b'"') {
                end += 1;
            }
            if end > start && end < units.len() {
                return Some(units[start..end].to_vec());
            }
        }
        index += 1;
    }
    None
}

fn find_ascii_digits(units: &[u16], start: usize) -> Option<(usize, usize)> {
    let mut index = start;
    while index < units.len() && (u16::from(b'0')..=u16::from(b'9')).contains(&units[index]) {
        index += 1;
    }
    if index > start {
        Some((start, index))
    } else {
        None
    }
}

fn find_ss_pid(units: &[u16]) -> Option<Vec<u16>> {
    let marker = [
        u16::from(b'p'),
        u16::from(b'i'),
        u16::from(b'd'),
        u16::from(b'='),
    ];
    let mut index = 0;
    while index + 4 <= units.len() {
        if units[index..index + 4] == marker
            && let Some((start, end)) = find_ascii_digits(units, index + 4)
        {
            return Some(units[start..end].to_vec());
        }
        index += 1;
    }
    None
}

fn find_slash_process(units: &[u16]) -> Option<(Vec<u16>, Vec<u16>)> {
    for start in 0..=units.len() {
        let digit_start = if start == 0 {
            0
        } else if start < units.len() && is_js_whitespace_unit(units[start]) {
            start + 1
        } else {
            continue;
        };
        let Some((pid_start, pid_end)) = find_ascii_digits(units, digit_start) else {
            continue;
        };
        if units.get(pid_end) != Some(&u16::from(b'/')) {
            continue;
        }
        let name_start = pid_end + 1;
        let mut name_end = name_start;
        while name_end < units.len() {
            let unit = units[name_end];
            if unit == u16::from(b',') || is_js_whitespace_unit(unit) {
                break;
            }
            name_end += 1;
        }
        if name_end > name_start {
            return Some((
                units[pid_start..pid_end].to_vec(),
                units[name_start..name_end].to_vec(),
            ));
        }
    }
    None
}

fn find_windows_process(units: &[u16]) -> Option<(Vec<u16>, Vec<u16>)> {
    for slash in 1..units.len() {
        if units[slash] != u16::from(b'/') {
            continue;
        }
        let prefix = &units[..slash];
        if prefix.iter().any(|&unit| is_line_terminator(unit)) {
            continue;
        }
        let Some((start, end)) = find_ascii_digits(units, slash + 1) else {
            continue;
        };
        if end == units.len() {
            return Some((prefix.to_vec(), units[start..end].to_vec()));
        }
    }
    None
}

fn match_bracketed_endpoint(normalized: &[u16]) -> Option<(&[u16], &[u16])> {
    if normalized.first() != Some(&u16::from(b'[')) {
        return None;
    }
    let colon = normalized
        .iter()
        .rposition(|&unit| unit == u16::from(b':'))?;
    let port = &normalized[colon + 1..];
    let port_ok = units_eq_ascii(port, "*")
        || (!port.is_empty()
            && port
                .iter()
                .all(|&unit| (u16::from(b'0')..=u16::from(b'9')).contains(&unit)));
    if !port_ok || colon < 2 || normalized[colon - 1] != u16::from(b']') {
        return None;
    }
    let inner = &normalized[1..colon - 1];
    if inner.iter().any(|&unit| is_line_terminator(unit)) {
        return None;
    }
    Some((inner, port))
}

fn match_dotted_endpoint(normalized: &[u16]) -> Option<(&[u16], &[u16])> {
    let dot = normalized
        .iter()
        .rposition(|&unit| unit == u16::from(b'.'))?;
    let port = &normalized[dot + 1..];
    let port_ok = units_eq_ascii(port, "*")
        || (!port.is_empty()
            && port
                .iter()
                .all(|&unit| (u16::from(b'0')..=u16::from(b'9')).contains(&unit)));
    if !port_ok {
        return None;
    }
    let address = &normalized[..dot];
    if address.iter().any(|&unit| is_line_terminator(unit)) {
        return None;
    }
    Some((address, port))
}

fn parse_endpoint(value: &[u16]) -> Option<(Vec<u16>, u32)> {
    let normalized = normalize_text(value, 600);
    if normalized.is_empty() {
        return None;
    }
    let (raw_address, raw_port) =
        if let Some((address, port)) = match_bracketed_endpoint(&normalized) {
            (address.to_vec(), port.to_vec())
        } else if let Some(colon) = normalized.iter().rposition(|&unit| unit == u16::from(b':')) {
            (
                normalized[..colon].to_vec(),
                normalized[colon + 1..].to_vec(),
            )
        } else if let Some((address, port)) = match_dotted_endpoint(&normalized) {
            (address.to_vec(), port.to_vec())
        } else {
            (Vec::new(), Vec::new())
        };
    let port = if units_eq_ascii(&raw_port, "*") {
        0.0
    } else {
        units_to_number(&raw_port)
    };
    let address_input = if raw_address.is_empty() {
        ascii_units("*")
    } else {
        raw_address
    };
    let address = normalize_address_units(&address_input);
    if address.is_empty() || !is_integer(port) || !(0.0..=MAX_PORT_NUMBER).contains(&port) {
        return None;
    }
    Some((address, port as u32))
}

fn service_name(port: u32, process: Option<&[u16]>) -> Vec<u16> {
    let known = match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        111 => Some("RPC portmapper"),
        123 => Some("NTP"),
        135 => Some("MS RPC"),
        139 => Some("NetBIOS"),
        143 => Some("IMAP"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        465 => Some("SMTPS"),
        587 => Some("SMTP submission"),
        636 => Some("LDAPS"),
        1433 => Some("SQL Server"),
        1521 => Some("Oracle"),
        2049 => Some("NFS"),
        2375 => Some("Docker API"),
        2379 => Some("etcd"),
        2380 => Some("etcd peer"),
        3306 => Some("MySQL"),
        5432 => Some("PostgreSQL"),
        5672 => Some("AMQP"),
        5900 => Some("VNC"),
        5985 => Some("WinRM HTTP"),
        5986 => Some("WinRM HTTPS"),
        6379 => Some("Redis"),
        6443 => Some("Kubernetes API"),
        8080 => Some("HTTP alternate"),
        8443 => Some("HTTPS alternate"),
        9092 => Some("Kafka"),
        9200 => Some("Elasticsearch"),
        11211 => Some("Memcached"),
        27017 => Some("MongoDB"),
        3389 => Some("RDP"),
        _ => None,
    };
    if let Some(name) = known {
        return ascii_units(name);
    }
    let normalized_process = normalize_text(process.unwrap_or(&[]), 80);
    if !normalized_process.is_empty() {
        return normalized_process;
    }
    ascii_units(&format!("Port {port}"))
}

fn port_rule_severity(port: u32, protocol: &str) -> Option<&'static str> {
    if protocol != "tcp" && !matches!(port, 111 | 2049 | 11211) {
        return None;
    }
    match port {
        21 => Some("high"),
        23 => Some("critical"),
        25 => Some("medium"),
        111 => Some("high"),
        139 => Some("high"),
        445 => Some("high"),
        1433 => Some("high"),
        1521 => Some("high"),
        2049 => Some("high"),
        2375 => Some("critical"),
        2379 => Some("critical"),
        2380 => Some("critical"),
        3306 => Some("high"),
        5432 => Some("high"),
        5900 => Some("high"),
        5985 => Some("high"),
        5986 => Some("medium"),
        6379 => Some("critical"),
        6443 => Some("high"),
        9200 => Some("high"),
        11211 => Some("critical"),
        27017 => Some("high"),
        3389 => Some("high"),
        _ => None,
    }
}

fn is_common_http_port(port: u32) -> bool {
    matches!(port, 80 | 8000 | 8080 | 8081 | 8888)
}

fn assess_port_risk(port: u32, protocol: &str, exposure: &[u16], source: &str) -> &'static str {
    if units_eq_ascii(exposure, "loopback") {
        return "info";
    }
    if let Some(severity) = port_rule_severity(port, protocol) {
        if source == "active" || units_eq_ascii(exposure, "unknown") {
            return "low";
        }
        return if severity == "critical" {
            "high"
        } else {
            severity
        };
    }
    if source == "active" {
        return "info";
    }
    if protocol == "tcp" && is_common_http_port(port) {
        return "low";
    }
    if units_eq_ascii(exposure, "all-interfaces") || units_eq_ascii(exposure, "public") {
        "low"
    } else {
        "info"
    }
}

#[derive(Clone)]
struct Port {
    id: Vec<u16>,
    protocol: &'static str,
    address: Vec<u16>,
    port: u32,
    service: Vec<u16>,
    process: Option<Vec<u16>>,
    pid: Option<f64>,
    source: &'static str,
    exposure: Vec<u16>,
    risk: &'static str,
    listener: bool,
}

fn parse_listener_line(fields: &[&[u16]], include_udp: bool, defer_exposure: bool) -> Option<Port> {
    let protocol = normalize_protocol(fields.first().copied().unwrap_or(&[]))?;
    if protocol == "udp" && !include_udp {
        return None;
    }
    let (address, port) = parse_endpoint(fields.get(1).copied().unwrap_or(&[]))?;
    if port < 1 {
        return None;
    }
    let process = extract_process(&join_fields(fields, 2));
    let process_name = process.as_ref().and_then(|value| value.name.as_deref());
    let pid = process.as_ref().and_then(|value| value.pid);
    let service = service_name(port, process_name);
    let (exposure, risk) = if defer_exposure {
        (ascii_units("unknown"), "info")
    } else {
        let exposure = classify_exposure_units(&address);
        let risk = assess_port_risk(port, protocol, &exposure, "listener");
        (exposure, risk)
    };
    let mut id = ascii_units(protocol);
    id.push(u16::from(b':'));
    id.extend_from_slice(&address);
    id.push(u16::from(b':'));
    id.extend(ascii_units(&port.to_string()));
    id.push(u16::from(b':'));
    if let Some(name) = process_name {
        id.extend_from_slice(name);
    }
    id.push(u16::from(b':'));
    if let Some(pid) = pid {
        id.extend(ascii_units(&js_number_to_string(pid)));
    }
    Some(Port {
        id,
        protocol,
        address,
        port,
        service,
        process: process.and_then(|value| value.name),
        pid,
        source: "listener",
        exposure,
        risk,
        listener: true,
    })
}

fn parse_active_scan_line(fields: &[&[u16]], defer_exposure: bool) -> Option<Port> {
    let protocol = normalize_protocol(fields.first().copied().unwrap_or(&[]))?;
    if protocol != "tcp" {
        return None;
    }
    let address = normalize_address_units(fields.get(1).copied().unwrap_or(&[]));
    let port_number = match fields.get(2) {
        Some(units) => units_to_number(units),
        None => f64::NAN,
    };
    let state = normalize_config_key(fields.get(3).copied().unwrap_or(&[]));
    if address.is_empty()
        || state != "open"
        || !is_integer(port_number)
        || !(1.0..=MAX_PORT_NUMBER).contains(&port_number)
    {
        return None;
    }
    let port = port_number as u32;
    let (exposure, risk) = if defer_exposure {
        (ascii_units("unknown"), "info")
    } else {
        let exposure = classify_exposure_units(&address);
        let risk = assess_port_risk(port, protocol, &exposure, "active");
        (exposure, risk)
    };
    let service = service_name(port, None);
    let mut id = ascii_units("tcp:");
    id.extend_from_slice(&address);
    id.push(u16::from(b':'));
    id.extend(ascii_units(&port.to_string()));
    id.extend(ascii_units(":active"));
    Some(Port {
        id,
        protocol,
        address,
        port,
        service,
        process: None,
        pid: None,
        source: "active",
        exposure,
        risk,
        listener: false,
    })
}

#[derive(Clone)]
struct ConfigFact {
    key: String,
    value: Vec<u16>,
    source: Option<Vec<u16>>,
}

#[derive(Clone)]
struct PackageUpdate {
    manager: Vec<u16>,
    name: Vec<u16>,
    current: Option<Vec<u16>>,
    candidate: Option<Vec<u16>>,
    security: bool,
}

struct PackageManagers {
    seen: HashSet<Vec<u16>>,
    values: Vec<Vec<u16>>,
}

impl PackageManagers {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            values: Vec::new(),
        }
    }

    fn add(&mut self, value: Vec<u16>) {
        if self.seen.insert(value.clone()) {
            self.values.push(value);
        }
    }
}

#[derive(Clone)]
struct FirewallSignal {
    name: Vec<u16>,
    state: &'static str,
    detail: Vec<u16>,
}

#[derive(Clone)]
struct TlsSignal {
    port: u32,
    subject: Option<Vec<u16>>,
    issuer: Option<Vec<u16>>,
    not_before: Option<Vec<u16>>,
    not_after: Option<Vec<u16>>,
    valid: bool,
    warning: Option<Vec<u16>>,
}

fn parse_config_fact(fields: &[&[u16]], hardening: bool) -> Option<ConfigFact> {
    let key = normalize_config_key(fields.first().copied().unwrap_or(&[]));
    let value = normalize_text(fields.get(1).copied().unwrap_or(&[]), 500);
    if key.is_empty() || value.is_empty() {
        return None;
    }
    if hardening {
        if !HARDENING_KEYS.contains(&key.as_str()) {
            return None;
        }
        if !value
            .iter()
            .all(|&unit| (u16::from(b'0')..=u16::from(b'9')).contains(&unit))
        {
            return None;
        }
    }
    let source_units = normalize_text(&join_fields(fields, 2), 500);
    let source = if source_units.is_empty() {
        None
    } else {
        Some(source_units)
    };
    Some(ConfigFact { key, value, source })
}

fn parse_package_line(
    fields: &[&[u16]],
    managers: &mut PackageManagers,
    updates: &mut Vec<PackageUpdate>,
) {
    let kind = normalize_config_key(fields.first().copied().unwrap_or(&[]));
    if kind == "manager" {
        let manager = normalize_text(fields.get(1).copied().unwrap_or(&[]), 80);
        if !manager.is_empty() {
            managers.add(manager);
        }
        return;
    }
    if (kind == "update" || kind == "security-update") && updates.len() < MAX_PACKAGE_UPDATES {
        let manager_raw = normalize_text(fields.get(1).copied().unwrap_or(&[]), 80);
        let manager = if manager_raw.is_empty() {
            ascii_units("unknown")
        } else {
            manager_raw
        };
        let name = normalize_text(fields.get(2).copied().unwrap_or(&[]), 180);
        if name.is_empty() {
            return;
        }
        managers.add(manager.clone());
        let current_raw = normalize_text(fields.get(3).copied().unwrap_or(&[]), 160);
        let candidate_raw = normalize_text(fields.get(4).copied().unwrap_or(&[]), 160);
        let current = if current_raw.is_empty() {
            None
        } else {
            Some(current_raw)
        };
        let candidate = if candidate_raw.is_empty() {
            None
        } else {
            Some(candidate_raw)
        };
        let joined = join_fields(fields, 0);
        let security = kind == "security-update"
            || contains_ascii_case_insensitive(&joined, &ascii_units("security"));
        updates.push(PackageUpdate {
            manager,
            name,
            current,
            candidate,
            security,
        });
    }
}

fn parse_firewall_line(fields: &[&[u16]]) -> Option<FirewallSignal> {
    let name = normalize_text(fields.first().copied().unwrap_or(&[]), 80);
    let raw_state = js_lowercase_units(&normalize_text(fields.get(1).copied().unwrap_or(&[]), 80));
    let detail_units = normalize_text(&join_fields(fields, 2), 500);
    let detail = if !detail_units.is_empty() {
        detail_units
    } else if !raw_state.is_empty() {
        raw_state.clone()
    } else {
        ascii_units("unknown")
    };
    if name.is_empty() {
        return None;
    }
    let partial = ascii_units("partial");
    let state = if ["enabled", "active", "running", "on"]
        .iter()
        .any(|text| units_eq_ascii(&raw_state, text))
    {
        "enabled"
    } else if ["disabled", "inactive", "stopped", "off", "not running"]
        .iter()
        .any(|text| units_eq_ascii(&raw_state, text))
    {
        "disabled"
    } else if raw_state
        .windows(partial.len())
        .any(|window| window == partial.as_slice())
    {
        "partial"
    } else {
        "unknown"
    };
    Some(FirewallSignal {
        name,
        state,
        detail,
    })
}

fn parse_tls_line(fields: &[&[u16]]) -> Option<TlsSignal> {
    let port_number = fields
        .first()
        .map_or(f64::NAN, |units| units_to_number(units));
    if !is_integer(port_number) || !(1.0..=MAX_PORT_NUMBER).contains(&port_number) {
        return None;
    }
    let optional_text = |index: usize, max: usize| {
        let value = normalize_text(fields.get(index).copied().unwrap_or(&[]), max);
        if value.is_empty() { None } else { Some(value) }
    };
    let subject = optional_text(1, 500);
    let issuer = optional_text(2, 500);
    let not_before = optional_text(3, 120);
    let not_after = optional_text(4, 120);
    let warning = optional_text(5, 500);
    let valid = warning.is_none() && (subject.is_some() || issuer.is_some() || not_after.is_some());
    Some(TlsSignal {
        port: port_number as u32,
        subject,
        issuer,
        not_before,
        not_after,
        valid,
        warning,
    })
}

#[derive(Clone)]
enum RecKind {
    Section,
    Status,
    Other,
}

#[derive(Clone)]
enum RecValue {
    Units(Vec<u16>),
    Undefined,
    Null,
    Other,
}

struct Record {
    kind: RecKind,
    value: RecValue,
}

fn split_lines(units: &[u16]) -> Vec<&[u16]> {
    let mut lines = Vec::new();
    let mut start = 0;
    for index in 0..units.len() {
        if units[index] == 10 {
            let mut end = index;
            if end > start && units[end - 1] == 13 {
                end -= 1;
            }
            lines.push(&units[start..end]);
            start = index + 1;
        }
    }
    lines.push(&units[start..]);
    lines
}

fn read_evidence_records(output: &[u16]) -> Vec<Record> {
    let mut records = Vec::new();
    for line in split_lines(output) {
        if starts_with_ascii(line, SECTION_MARKER) {
            records.push(Record {
                kind: RecKind::Section,
                value: RecValue::Units(normalize_text(&line[SECTION_MARKER.len()..], 40)),
            });
        } else if starts_with_ascii(line, STATUS_MARKER) {
            records.push(Record {
                kind: RecKind::Status,
                value: RecValue::Units(normalize_text(&line[STATUS_MARKER.len()..], 120)),
            });
        } else {
            let value = normalize_text(line, 3_000);
            if !value.is_empty() {
                records.push(Record {
                    kind: RecKind::Other,
                    value: RecValue::Units(value),
                });
            }
        }
    }
    records
}

fn record_property(item: &Value, key: &str) -> Value {
    match item {
        Value::Object(object) => {
            let target = if object.len() == 1
                && let Some(Value::Object(inner)) = object.get("$object")
            {
                inner
            } else {
                object
            };
            target.get(key).cloned().unwrap_or_else(undefined_marker)
        }
        _ => undefined_marker(),
    }
}

fn build_records(output: &Value, records: &Value) -> Result<Vec<Record>, String> {
    if is_undefined_marker(records) || matches!(records, Value::Null) {
        let output_units = match as_js_string_units(output) {
            Some(units) => units,
            None => {
                return Err(if matches!(output, Value::Null) {
                    "TypeError: Cannot read properties of null (reading 'split')".into()
                } else if is_undefined_marker(output) {
                    "TypeError: Cannot read properties of undefined (reading 'split')".into()
                } else {
                    "TypeError: output.split is not a function".into()
                });
            }
        };
        return Ok(read_evidence_records(&output_units));
    }
    match records {
        Value::Array(items) => {
            let mut records = Vec::with_capacity(items.len());
            for item in items {
                if matches!(item, Value::Null) {
                    return Err(
                        "TypeError: Cannot destructure property 'kind' of '.for' as it is null."
                            .into(),
                    );
                }
                if is_undefined_marker(item) {
                    return Err(
                        "TypeError: Cannot destructure property 'kind' of '.for' as it is undefined."
                            .into(),
                    );
                }
                let kind_value = record_property(item, "kind");
                let value_value = record_property(item, "value");
                let kind = match as_js_string_units(&kind_value) {
                    Some(units) if units_eq_ascii(&units, "section") => RecKind::Section,
                    Some(units) if units_eq_ascii(&units, "status") => RecKind::Status,
                    _ => RecKind::Other,
                };
                let value = match as_js_string_units(&value_value) {
                    Some(units) => RecValue::Units(units),
                    None if is_undefined_marker(&value_value) => RecValue::Undefined,
                    None if matches!(value_value, Value::Null) => RecValue::Null,
                    None => RecValue::Other,
                };
                records.push(Record { kind, value });
            }
            Ok(records)
        }
        Value::String(_) => Ok(Vec::new()),
        Value::Object(object)
            if object.len() == 1 && object.contains_key("$utf16") =>
        {
            Ok(Vec::new())
        }
        _ => Err(
            "TypeError: ((intermediate value) ?? readEvidenceRecords) is not a function or its return value is not iterable"
                .into(),
        ),
    }
}

enum Classifier {
    None,
    Undefined,
    Items(Vec<Option<Vec<u16>>>),
}

fn decode_exposures(value: &Value) -> Classifier {
    if is_undefined_marker(value) {
        return Classifier::None;
    }
    if matches!(value, Value::Null) {
        return Classifier::Undefined;
    }
    if let Value::Array(items) = value {
        let parsed = items
            .iter()
            .map(|item| {
                if matches!(item, Value::Null) || is_undefined_marker(item) {
                    None
                } else {
                    as_js_string_units(item)
                }
            })
            .collect();
        return Classifier::Items(parsed);
    }
    Classifier::Items(Vec::new())
}

fn unique_by<T>(values: Vec<T>, key: impl Fn(&T) -> Vec<u16>) -> Vec<T> {
    let mut positions: HashMap<Vec<u16>, usize> = HashMap::new();
    let mut result: Vec<T> = Vec::new();
    for value in values {
        let entry_key = key(&value);
        if let Some(&index) = positions.get(&entry_key) {
            result[index] = value;
        } else {
            positions.insert(entry_key, result.len());
            result.push(value);
        }
    }
    result
}

fn merge_port_evidence(listener_ports: &[Port], active_ports: &[Port]) -> Vec<Port> {
    let mut listener_by_protocol_port: HashMap<(&'static str, u32), Vec<&Port>> = HashMap::new();
    for port in listener_ports {
        listener_by_protocol_port
            .entry((port.protocol, port.port))
            .or_default()
            .push(port);
    }
    let mut merged = listener_ports.to_vec();
    for active in active_ports {
        let listeners = listener_by_protocol_port
            .get(&(active.protocol, active.port))
            .map_or(&[][..], Vec::as_slice);
        let active_ip = is_ip_units(&active.address);
        let has_equivalent = listeners.iter().any(|listener| {
            listener.address == active.address
                || (active_ip != 0 && units_eq_ascii(&listener.address, "*"))
                || (active_ip == 4 && units_eq_ascii(&listener.address, "0.0.0.0"))
                || (active_ip == 6 && units_eq_ascii(&listener.address, "::"))
        });
        if !has_equivalent {
            merged.push(active.clone());
        }
    }
    merged
}

fn compare_ports(left: &Port, right: &Port) -> Ordering {
    let protocol = locale_compare_units(&ascii_units(left.protocol), &ascii_units(right.protocol));
    if protocol != Ordering::Equal {
        return protocol;
    }
    match left.port.cmp(&right.port) {
        Ordering::Equal => locale_compare_units(&left.address, &right.address),
        other => other,
    }
}

fn fact_value(fact: &ConfigFact) -> Value {
    let mut map = Map::new();
    map.insert("key".into(), Value::String(fact.key.clone()));
    map.insert("value".into(), js_string_value(&fact.value));
    map.insert(
        "source".into(),
        fact.source
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    Value::Object(map)
}

fn port_value(port: &Port) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), js_string_value(&port.id));
    map.insert("protocol".into(), Value::String(port.protocol.into()));
    map.insert("address".into(), js_string_value(&port.address));
    map.insert("port".into(), Value::Number(Number::from(port.port)));
    map.insert("service".into(), js_string_value(&port.service));
    if port.listener {
        map.insert(
            "process".into(),
            port.process
                .as_ref()
                .map_or_else(undefined_marker, |units| js_string_value(units)),
        );
        map.insert(
            "pid".into(),
            port.pid.map_or_else(undefined_marker, number_from_f64),
        );
    }
    map.insert("source".into(), Value::String(port.source.into()));
    map.insert("exposure".into(), js_string_value(&port.exposure));
    map.insert("risk".into(), Value::String(port.risk.into()));
    Value::Object(map)
}

fn package_value(update: &PackageUpdate) -> Value {
    let mut map = Map::new();
    map.insert("manager".into(), js_string_value(&update.manager));
    map.insert("name".into(), js_string_value(&update.name));
    map.insert(
        "currentVersion".into(),
        update
            .current
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert(
        "candidateVersion".into(),
        update
            .candidate
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert("security".into(), Value::Bool(update.security));
    Value::Object(map)
}

fn firewall_value(signal: &FirewallSignal) -> Value {
    let mut map = Map::new();
    map.insert("name".into(), js_string_value(&signal.name));
    map.insert("state".into(), Value::String(signal.state.into()));
    map.insert("detail".into(), js_string_value(&signal.detail));
    Value::Object(map)
}

fn tls_value(signal: &TlsSignal) -> Value {
    let mut map = Map::new();
    map.insert("port".into(), Value::Number(Number::from(signal.port)));
    map.insert(
        "subject".into(),
        signal
            .subject
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert(
        "issuer".into(),
        signal
            .issuer
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert(
        "notBefore".into(),
        signal
            .not_before
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert(
        "notAfter".into(),
        signal
            .not_after
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    map.insert("valid".into(), Value::Bool(signal.valid));
    map.insert(
        "warning".into(),
        signal
            .warning
            .as_ref()
            .map_or_else(undefined_marker, |units| js_string_value(units)),
    );
    Value::Object(map)
}

fn parse_identity_line(
    identity: &mut Map<String, Value>,
    hostname_present: &mut bool,
    fields: &[&[u16]],
) {
    let key = normalize_config_key(fields.first().copied().unwrap_or(&[]));
    let value = normalize_text(&join_fields(fields, 1), 500);
    if value.is_empty() {
        return;
    }
    match key.as_str() {
        "hostname" => {
            *hostname_present = true;
            identity.insert("hostname".into(), js_string_value(&value));
        }
        "os" => {
            identity.insert("osName".into(), js_string_value(&value));
        }
        "kernel" => {
            identity.insert("kernel".into(), js_string_value(&value));
        }
        "arch" => {
            identity.insert("architecture".into(), js_string_value(&value));
        }
        _ => {}
    }
}

pub fn parse_security_collector_output(
    output: &Value,
    include_udp: &Value,
    records: &Value,
    exposures: &Value,
) -> Result<Value, String> {
    let include_udp = if is_undefined_marker(include_udp) {
        true
    } else {
        js_truthy(include_udp)
    };
    let classifier = decode_exposures(exposures);
    let records = build_records(output, records)?;

    let mut section: Option<usize> = None;
    let mut statuses: [Option<Vec<u16>>; 8] = std::array::from_fn(|_| None);
    let mut identity = Map::new();
    let mut hostname_present = false;
    let mut listener_ports: Vec<Port> = Vec::new();
    let mut active_ports: Vec<Port> = Vec::new();
    let mut ssh_config: Vec<ConfigFact> = Vec::new();
    let mut hardening: Vec<ConfigFact> = Vec::new();
    let mut package_managers = PackageManagers::new();
    let mut package_updates: Vec<PackageUpdate> = Vec::new();
    let mut firewall: Vec<FirewallSignal> = Vec::new();
    let mut tls: Vec<TlsSignal> = Vec::new();

    for record in &records {
        match record.kind {
            RecKind::Section => {
                section = match &record.value {
                    RecValue::Units(units) => is_security_section(units),
                    _ => None,
                };
                continue;
            }
            RecKind::Status => {
                if let Some(current) = section {
                    statuses[current] = match &record.value {
                        RecValue::Units(units) => Some(units.clone()),
                        _ => Some(Vec::new()),
                    };
                }
                continue;
            }
            RecKind::Other => {}
        }
        let Some(current) = section else {
            continue;
        };
        let value_units = match &record.value {
            RecValue::Units(units) => units.clone(),
            RecValue::Undefined => {
                return Err(
                    "TypeError: Cannot read properties of undefined (reading 'split')".into(),
                );
            }
            RecValue::Null => {
                return Err("TypeError: Cannot read properties of null (reading 'split')".into());
            }
            RecValue::Other => return Err("TypeError: value.split is not a function".into()),
        };
        let fields = split_units(&value_units, u16::from(b'\t'));
        match current {
            0 => parse_identity_line(&mut identity, &mut hostname_present, &fields),
            1 => {
                if listener_ports.len() < MAX_PORTS
                    && let Some(port) = parse_listener_line(
                        &fields,
                        include_udp,
                        !matches!(classifier, Classifier::None),
                    )
                {
                    listener_ports.push(port);
                }
            }
            2 => {
                if active_ports.len() < MAX_PORTS
                    && let Some(port) =
                        parse_active_scan_line(&fields, !matches!(classifier, Classifier::None))
                {
                    active_ports.push(port);
                }
            }
            3 => {
                if ssh_config.len() < 100
                    && let Some(fact) = parse_config_fact(&fields, false)
                {
                    ssh_config.push(fact);
                }
            }
            4 => parse_package_line(&fields, &mut package_managers, &mut package_updates),
            5 => {
                if firewall.len() < MAX_FIREWALL_SIGNALS
                    && let Some(signal) = parse_firewall_line(&fields)
                {
                    firewall.push(signal);
                }
            }
            6 => {
                if tls.len() < MAX_TLS_SIGNALS
                    && let Some(signal) = parse_tls_line(&fields)
                {
                    tls.push(signal);
                }
            }
            7 => {
                if hardening.len() < 20
                    && let Some(fact) = parse_config_fact(&fields, true)
                {
                    hardening.push(fact);
                }
            }
            _ => {}
        }
    }

    if !matches!(classifier, Classifier::None) {
        let items: &[Option<Vec<u16>>] = match &classifier {
            Classifier::Items(items) => items,
            _ => &[],
        };
        let ports = listener_ports.iter_mut().chain(active_ports.iter_mut());
        for (index, port) in ports.enumerate() {
            let exposure = items
                .get(index)
                .and_then(|item| item.clone())
                .unwrap_or_else(|| classify_exposure_units(&port.address));
            port.exposure = exposure;
            port.risk = assess_port_risk(port.port, port.protocol, &port.exposure, port.source);
        }
    }

    let mut coverage_values = Vec::with_capacity(SECURITY_CHECKS.len());
    for (index, &check) in SECURITY_CHECKS.iter().enumerate() {
        let source = statuses[index].as_deref();
        let mut map = Map::new();
        map.insert("check".into(), Value::String(check.into()));
        let status = match source {
            Some(units) if units_eq_ascii(units, "skipped") => {
                map.insert("status".into(), Value::String("skipped".into()));
                "skipped"
            }
            None => {
                map.insert("status".into(), Value::String("unavailable".into()));
                "unavailable"
            }
            Some(units) if units.is_empty() || units_eq_ascii(units, "unavailable") => {
                map.insert("status".into(), Value::String("unavailable".into()));
                "unavailable"
            }
            Some(units) => {
                let hardening_distinct: HashSet<&str> =
                    hardening.iter().map(|fact| fact.key.as_str()).collect();
                let partial = units_eq_ascii(units, "partial")
                    || (check == "ssh"
                        && ((!units_eq_ascii(units, "sshd -G")
                            && !units_eq_ascii(units, "sshd -T"))
                            || ssh_config.is_empty()))
                    || (check == "hardening" && hardening_distinct.len() < HARDENING_KEYS.len())
                    || (check == "tls"
                        && tls.is_empty()
                        && listener_ports.iter().any(|port| {
                            port.protocol == "tcp" && matches!(port.port, 443 | 6443 | 8443 | 9443)
                        }))
                    || (check == "firewall"
                        && !firewall
                            .iter()
                            .any(|signal| signal.state == "enabled" || signal.state == "disabled"));
                let status = if partial { "partial" } else { "collected" };
                map.insert("status".into(), Value::String(status.into()));
                map.insert("source".into(), js_string_value(units));
                status
            }
        };
        coverage_values.push((status, Value::Object(map)));
    }

    let mut warnings_units: Vec<Vec<u16>> = Vec::new();
    for check in ["listeners", "active-scan", "firewall"] {
        if coverage_values
            .iter()
            .any(|(status, value)| *status == "unavailable" && value["check"] == check)
        {
            warnings_units.push(ascii_units(&format!(
                "No compatible {check} collector was available."
            )));
        }
    }

    let merged_ports = merge_port_evidence(&listener_ports, &active_ports);
    if !hostname_present {
        warnings_units.push(ascii_units("Remote hostname was unavailable."));
    }
    if merged_ports.len() >= MAX_PORTS {
        warnings_units.push(ascii_units(&format!(
            "Listening port evidence was capped at {} records.",
            grouped_integer(MAX_PORTS)
        )));
    }
    if package_updates.len() >= MAX_PACKAGE_UPDATES {
        warnings_units.push(ascii_units(&format!(
            "Package update evidence was capped at {} records.",
            grouped_integer(MAX_PACKAGE_UPDATES)
        )));
    }

    let mut ports = unique_by(merged_ports, |port| port.id.clone());
    ports.sort_by(compare_ports);

    let mut hardening = unique_by(hardening, |fact| ascii_units(&fact.key));
    let _ = &mut hardening;

    package_managers.values.sort();
    let package_managers_values: Vec<Value> = package_managers
        .values
        .iter()
        .map(|units| js_string_value(units))
        .collect();

    let package_updates = unique_by(package_updates, |update| {
        let mut key = Vec::new();
        key.extend_from_slice(&update.manager);
        key.push(u16::from(b':'));
        key.extend_from_slice(&update.name);
        key.push(u16::from(b':'));
        if let Some(candidate) = &update.candidate {
            key.extend_from_slice(candidate);
        }
        key
    });
    let package_updates: Vec<PackageUpdate> = package_updates
        .into_iter()
        .take(MAX_PACKAGE_UPDATES)
        .collect();

    let firewall = unique_by(firewall, |signal| {
        let mut key = Vec::new();
        key.extend_from_slice(&signal.name);
        key.push(u16::from(b':'));
        key.extend_from_slice(&ascii_units(signal.state));
        key.push(u16::from(b':'));
        key.extend_from_slice(&signal.detail);
        key
    });

    let tls = unique_by(tls, |signal| {
        let mut key = ascii_units(&signal.port.to_string());
        key.push(u16::from(b':'));
        if let Some(subject) = &signal.subject {
            key.extend_from_slice(subject);
        }
        key.push(u16::from(b':'));
        if let Some(not_after) = &signal.not_after {
            key.extend_from_slice(not_after);
        }
        key
    });

    let mut output_map = Map::new();
    output_map.insert("identity".into(), Value::Object(identity));
    output_map.insert(
        "ports".into(),
        Value::Array(ports.iter().map(port_value).collect()),
    );
    output_map.insert(
        "sshConfig".into(),
        Value::Array(ssh_config.iter().map(fact_value).collect()),
    );
    output_map.insert(
        "hardening".into(),
        Value::Array(hardening.iter().map(fact_value).collect()),
    );
    output_map.insert(
        "coverage".into(),
        Value::Array(
            coverage_values
                .into_iter()
                .map(|(_, value)| value)
                .collect(),
        ),
    );
    output_map.insert(
        "packageManagers".into(),
        Value::Array(package_managers_values),
    );
    output_map.insert(
        "packageUpdates".into(),
        Value::Array(package_updates.iter().map(package_value).collect()),
    );
    output_map.insert(
        "firewall".into(),
        Value::Array(firewall.iter().map(firewall_value).collect()),
    );
    output_map.insert(
        "tls".into(),
        Value::Array(tls.iter().map(tls_value).collect()),
    );
    output_map.insert(
        "warnings".into(),
        Value::Array(
            warnings_units
                .iter()
                .map(|units| js_string_value(units))
                .collect(),
        ),
    );
    Ok(Value::Object(output_map))
}
