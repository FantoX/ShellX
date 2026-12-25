use serde_json::{Map, Value, json};

fn undef() -> Value {
    json!({ "$undefined": true })
}

fn object_marker<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(object) if object.len() == 1 => object.get(key),
        _ => None,
    }
}

fn is_undef(value: &Value) -> bool {
    object_marker(value, "$undefined").and_then(Value::as_bool) == Some(true)
}

fn as_js_string(value: &Value) -> Option<Vec<u16>> {
    match value {
        Value::String(text) => Some(text.encode_utf16().collect()),
        _ => object_marker(value, "$utf16")?
            .as_array()?
            .iter()
            .map(|unit| unit.as_u64().and_then(|unit| u16::try_from(unit).ok()))
            .collect(),
    }
}

fn js_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        _ => match object_marker(value, "$num")?.as_str()? {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            "-0" => Some(-0.0),
            _ => None,
        },
    }
}

fn js_string_value(units: &[u16]) -> Value {
    match String::from_utf16(units) {
        Ok(text) => Value::String(text),
        Err(_) => json!({ "$utf16": units }),
    }
}

fn get_prop(value: &Value, key: &str) -> Result<Value, String> {
    match value {
        Value::Null => Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        )),
        _ if is_undef(value) => Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        )),
        Value::Object(object) => {
            let target = object_marker(value, "$object")
                .and_then(Value::as_object)
                .unwrap_or(object);
            Ok(target.get(key).cloned().unwrap_or_else(undef))
        }
        _ => Ok(undef()),
    }
}

fn is_js_string(value: &Value, expected: &str) -> bool {
    as_js_string(value).is_some_and(|units| units == expected.encode_utf16().collect::<Vec<u16>>())
}

fn truthy(value: &Value) -> bool {
    if is_undef(value) {
        return false;
    }
    if let Some(units) = as_js_string(value) {
        return !units.is_empty();
    }
    if let Some(number) = js_number(value) {
        return number != 0.0 && !number.is_nan();
    }
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        _ => true,
    }
}

fn strict_equals(left: &Value, right: &Value) -> bool {
    if is_undef(left) && is_undef(right) {
        return true;
    }
    if let (Some(left), Some(right)) = (as_js_string(left), as_js_string(right)) {
        return left == right;
    }
    if let (Some(left), Some(right)) = (js_number(left), js_number(right)) {
        return !left.is_nan() && !right.is_nan() && left == right;
    }
    match (left, right) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(left), Value::Bool(right)) => left == right,
        _ => false,
    }
}

fn is_js_space(character: char) -> bool {
    (character.is_whitespace() && character != '\u{85}') || character == '\u{feff}'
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
    if is_undef(value) {
        return "undefined".encode_utf16().collect();
    }
    if let Some(units) = as_js_string(value) {
        return units;
    }
    if let Some(number) = js_number(value) {
        return js_number_to_string(number).encode_utf16().collect();
    }
    match value {
        Value::Null => "null".encode_utf16().collect(),
        Value::Bool(true) => "true".encode_utf16().collect(),
        Value::Bool(false) => "false".encode_utf16().collect(),
        Value::Array(items) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(u16::from(b','));
                }
                if !matches!(item, Value::Null) && !is_undef(item) {
                    out.extend(js_to_string(item));
                }
            }
            out
        }
        _ => "[object Object]".encode_utf16().collect(),
    }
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
    let trimmed = text.trim_matches(is_js_space);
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
    unsigned
        .parse::<f64>()
        .map_or(f64::NAN, |value| sign * value)
}

fn string_units_to_number(units: &[u16]) -> f64 {
    String::from_utf16(units).map_or(f64::NAN, |text| string_to_number(&text))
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

fn is_ip_units(units: &[u16]) -> u8 {
    let Some(text) = ascii_text(units) else {
        return 0;
    };
    if is_ipv4_str(&text) {
        4
    } else if is_ipv6_str(&text) {
        6
    } else {
        0
    }
}

fn is_ip_value(value: &Value) -> u8 {
    is_ip_units(&js_to_string(value))
}

fn ipv4_number(units: &[u16]) -> u32 {
    let Some(text) = ascii_text(units) else {
        return 0;
    };
    text.split('.').fold(0u32, |value, part| {
        value
            .wrapping_shl(8)
            .wrapping_add(part.parse::<u32>().unwrap_or(0))
    })
}

fn is_address_in_interface_subnet(address: &Value, iface: &Value) -> Result<bool, String> {
    let family = get_prop(iface, "family")?;
    if !is_js_string(&family, "IPv4") || is_ip_value(address) != 4 {
        return Ok(false);
    }
    let cidr = get_prop(iface, "cidr")?;
    if !truthy(&cidr) {
        return Ok(false);
    }
    let Some(cidr_units) = as_js_string(&cidr) else {
        return Err(
            "TypeError: cidr.split is not a function or its return value is not iterable".into(),
        );
    };
    let mut parts = cidr_units.split(|&unit| unit == u16::from(b'/'));
    let network = parts.next().unwrap_or(&[]);
    let prefix = parts.next().map_or(f64::NAN, string_units_to_number);
    if network.is_empty()
        || !prefix.is_finite()
        || prefix.fract() != 0.0
        || !(0.0..=32.0).contains(&prefix)
        || is_ip_units(network) != 4
    {
        return Ok(false);
    }
    let mask = if prefix == 0.0 {
        0
    } else {
        0xffff_ffffu32 << (32 - prefix as u32)
    };
    let Some(address_units) = as_js_string(address) else {
        return Err("TypeError: address.split is not a function".into());
    };
    Ok((ipv4_number(&address_units) & mask) == (ipv4_number(network) & mask))
}

fn get_target_address(profile: &Value, route: &Value) -> Result<Value, String> {
    let host = get_prop(profile, "host")?;
    if is_ip_value(&host) != 0 {
        return Ok(host);
    }
    let route_host = get_prop(route, "host")?;
    if strict_equals(&route_host, &host) {
        let remote = get_prop(route, "remoteAddress")?;
        if is_ip_value(&remote) != 0 {
            return Ok(remote);
        }
    }
    Ok(undef())
}

fn find_stored_lan_interface(
    route: &Value,
    target: &Value,
    interfaces: &Value,
) -> Result<Option<Value>, String> {
    let Value::Array(items) = interfaces else {
        return Err(if matches!(interfaces, Value::Null) {
            "TypeError: Cannot read properties of null (reading 'find')"
        } else if is_undef(interfaces) {
            "TypeError: Cannot read properties of undefined (reading 'find')"
        } else {
            "TypeError: currentInterfaces.find is not a function"
        }
        .into());
    };
    let route_local = get_prop(route, "localAddress")?;
    for item in items {
        if strict_equals(&get_prop(item, "address")?, &route_local)
            && is_address_in_interface_subnet(target, item)?
        {
            return Ok(Some(item.clone()));
        }
    }
    let interface_name = get_prop(route, "interfaceName")?;
    if !truthy(&interface_name) {
        return Ok(None);
    }
    let route_family = get_prop(route, "interfaceFamily")?;
    for item in items {
        if strict_equals(&get_prop(item, "name")?, &interface_name)
            && strict_equals(&get_prop(item, "family")?, &route_family)
            && is_address_in_interface_subnet(target, item)?
        {
            return Ok(Some(item.clone()));
        }
    }
    Ok(None)
}

fn plan_attempts(profile: &Value, interfaces: &Value) -> Result<Vec<Value>, String> {
    let mut attempts = Vec::new();
    let stored = get_prop(profile, "networkRoute")?;
    let kind = match &stored {
        Value::Null => undef(),
        _ if is_undef(&stored) => undef(),
        _ => get_prop(&stored, "kind")?,
    };
    if is_js_string(&kind, "lan") {
        let target = get_target_address(profile, &stored)?;
        let iface = if truthy(&target) {
            find_stored_lan_interface(&stored, &target, interfaces)?
        } else {
            None
        };
        if let Some(iface) = iface
            && truthy(&iface)
            && truthy(&target)
        {
            let address = get_prop(&iface, "address")?;
            let name = get_prop(&iface, "name")?;
            let mut label = js_to_string(&name);
            label.extend(" (".encode_utf16());
            label.extend(js_to_string(&address));
            label.push(u16::from(b')'));
            let mut attempt = Map::new();
            attempt.insert("mode".into(), Value::String("stored-lan".into()));
            attempt.insert("localAddress".into(), address);
            attempt.insert("interfaceName".into(), name);
            attempt.insert("label".into(), js_string_value(&label));
            attempts.push(Value::Object(attempt));
        }
    }
    let mut attempt = Map::new();
    attempt.insert("mode".into(), Value::String("default".into()));
    attempt.insert("label".into(), Value::String("OS default route".into()));
    attempts.push(Value::Object(attempt));
    Ok(attempts)
}

fn describe_attempt_value(attempt: &Value) -> Result<Value, String> {
    let mode = get_prop(attempt, "mode")?;
    let prefix = if is_js_string(&mode, "stored-lan") {
        "Trying stored LAN route through "
    } else {
        "Trying "
    };
    let label = get_prop(attempt, "label")?;
    let mut output = prefix.encode_utf16().collect::<Vec<u16>>();
    output.extend(js_to_string(&label));
    Ok(js_string_value(&output))
}

pub fn build_network_route_attempts_for_interfaces(
    profile: Value,
    interfaces: Value,
) -> Result<Vec<Value>, String> {
    plan_attempts(&profile, &interfaces)
}

pub fn describe_network_attempt(attempt: &Value) -> Result<String, String> {
    let value = describe_attempt_value(attempt)?;
    let units = as_js_string(&value).unwrap_or_default();
    Ok(String::from_utf16_lossy(&units))
}
