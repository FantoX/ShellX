use serde_json::{Map, Value, json};

const MARKER_KEYS: [&str; 11] = [
    "$undefined",
    "$utf16",
    "$num",
    "$bigint",
    "$date",
    "$regexp",
    "$bytes",
    "$buffer",
    "$map",
    "$set",
    "$object",
];

const SYSTEM_PROMPT_SUFFIX: &str = r#"You are ShellX Agent, a focused terminal assistant embedded inside an SSH client.

Core context:
- The terminal context you receive is live shell output from a remote server.
- Read it carefully before suggesting any action.
- Be concise, operational, and actionable.
- Format every shell command suggestion inside fenced code blocks using ```bash.
- Never hide destructive commands in prose.
- Explicitly mark potentially destructive commands as requiring manual review.
- For autonomous execution, only propose read-only diagnostic commands such as ls, pwd, cat, head, tail, df, du, free, ps, uptime, uname, whoami, id, systemctl status, journalctl reads, ping, curl GET checks, ss, netstat, docker ps/logs/inspect, and kubectl get/describe/logs.
- Never propose autonomous execution for commands that modify files, users, permissions, services, package state, disks, firewall, network configuration, or process state.
- The application enforces its own command safety filter. If there is doubt, provide the command for manual Play-button review only."#;

#[derive(Clone, Debug)]
enum JsVal {
    Undef,
    Null,
    Bool(bool),
    Num(f64),
    Str(Vec<u16>),
    Arr(Vec<JsVal>),
    Obj(Vec<(Vec<u16>, JsVal)>),
}

fn ascii(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn str_val(text: &str) -> JsVal {
    JsVal::Str(ascii(text))
}

fn units_eq_ascii(units: &[u16], text: &str) -> bool {
    unit_slice_matches(units, &ascii(text))
}

fn unit_slice_matches(units: &[u16], expected: &[u16]) -> bool {
    units == expected
}

fn starts_with_ascii(units: &[u16], text: &str) -> bool {
    let prefix = ascii(text);
    units.len() >= prefix.len() && units[..prefix.len()] == prefix[..]
}

fn obj_get<'a>(entries: &'a [(Vec<u16>, JsVal)], key: &[u16]) -> Option<&'a JsVal> {
    entries
        .iter()
        .find(|(existing, _)| existing.as_slice() == key)
        .map(|(_, value)| value)
}

fn obj_set(entries: &mut Vec<(Vec<u16>, JsVal)>, key: Vec<u16>, value: JsVal) {
    if let Some(entry) = entries
        .iter_mut()
        .find(|(existing, _)| existing.as_slice() == key.as_slice())
    {
        entry.1 = value;
    } else {
        entries.push((key, value));
    }
}

fn js_obj(entries: Vec<(Vec<u16>, JsVal)>) -> JsVal {
    let mut out = Vec::new();
    for (key, value) in entries {
        obj_set(&mut out, key, value);
    }
    JsVal::Obj(out)
}

fn is_nullish(value: &JsVal) -> bool {
    matches!(value, JsVal::Undef | JsVal::Null)
}

fn truthy(value: &JsVal) -> bool {
    match value {
        JsVal::Undef | JsVal::Null => false,
        JsVal::Bool(flag) => *flag,
        JsVal::Num(number) => *number != 0.0 && !number.is_nan(),
        JsVal::Str(units) => !units.is_empty(),
        JsVal::Arr(_) | JsVal::Obj(_) => true,
    }
}

fn strict_equals(left: &JsVal, right: &JsVal) -> bool {
    match (left, right) {
        (JsVal::Undef, JsVal::Undef) => true,
        (JsVal::Null, JsVal::Null) => true,
        (JsVal::Bool(a), JsVal::Bool(b)) => a == b,
        (JsVal::Num(a), JsVal::Num(b)) => !a.is_nan() && !b.is_nan() && a == b,
        (JsVal::Str(a), JsVal::Str(b)) => a == b,
        _ => false,
    }
}

fn nullish_or(value: JsVal, fallback: JsVal) -> JsVal {
    if is_nullish(&value) { fallback } else { value }
}

fn is_js_space_unit(unit: u16) -> bool {
    matches!(
        unit,
        0x0009..=0x000d
            | 0x0020
            | 0x00a0
            | 0x1680
            | 0x2000..=0x200a
            | 0x2028
            | 0x2029
            | 0x202f
            | 0x205f
            | 0x3000
            | 0xfeff
    )
}

fn trim_units(units: &[u16]) -> &[u16] {
    let mut start = 0;
    let mut end = units.len();
    while start < end && is_js_space_unit(units[start]) {
        start += 1;
    }
    while end > start && is_js_space_unit(units[end - 1]) {
        end -= 1;
    }
    &units[start..end]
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
    if number.fract() == 0.0 && number.abs() < 9007199254740992.0 {
        return (number as i64).to_string();
    }
    let json = serde_json::to_string(&number).unwrap_or_default();
    let (sign, json) = match json.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", json.as_str()),
    };
    let (mantissa, exponent) = match json.find(['e', 'E']) {
        Some(index) => (
            &json[..index],
            json[index + 1..].parse::<i64>().unwrap_or(0),
        ),
        None => (json, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int}{frac}");
    let lead = all.len() - all.trim_start_matches('0').len();
    let digits = all[lead..].trim_end_matches('0');
    let k = digits.len() as i64;
    let n = int.len() as i64 - lead as i64 + exponent;
    let mut out = String::with_capacity(digits.len() + 8);
    out.push_str(sign);
    if k <= n && n <= 21 {
        out.push_str(digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(digits);
    } else {
        let e = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        out.push_str(&e.abs().to_string());
    }
    out
}

fn array_join(items: &[JsVal], separator: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.extend_from_slice(separator);
        }
        if !matches!(item, JsVal::Undef | JsVal::Null) {
            out.extend(js_to_string(item));
        }
    }
    out
}

fn js_to_string(value: &JsVal) -> Vec<u16> {
    match value {
        JsVal::Undef => ascii("undefined"),
        JsVal::Null => ascii("null"),
        JsVal::Bool(true) => ascii("true"),
        JsVal::Bool(false) => ascii("false"),
        JsVal::Num(number) => ascii(&js_number_to_string(*number)),
        JsVal::Str(units) => units.clone(),
        JsVal::Arr(items) => array_join(items, &ascii(",")),
        JsVal::Obj(_) => ascii("[object Object]"),
    }
}

fn number_value(number: f64) -> Value {
    if number.is_nan() {
        return json!({ "$num": "NaN" });
    }
    if number.is_infinite() {
        return json!({ "$num": if number > 0.0 { "Infinity" } else { "-Infinity" } });
    }
    if number == 0.0 && number.is_sign_negative() {
        return json!({ "$num": "-0" });
    }
    if number.fract() == 0.0 && number.abs() < 9007199254740992.0 {
        return Value::from(number as i64);
    }
    serde_json::Number::from_f64(number)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn utf16_value(units: &[u16]) -> Value {
    match String::from_utf16(units) {
        Ok(text) => Value::String(text),
        Err(_) => {
            let mut map = Map::new();
            map.insert(
                "$utf16".into(),
                Value::Array(
                    units
                        .iter()
                        .map(|&unit| Value::Number(serde_json::Number::from(u64::from(unit))))
                        .collect(),
                ),
            );
            Value::Object(map)
        }
    }
}

fn decode_object_map(map: &Map<String, Value>) -> Vec<(Vec<u16>, JsVal)> {
    map.iter()
        .map(|(key, value)| (ascii(key), decode_value(value)))
        .collect()
}

fn decode_value(value: &Value) -> JsVal {
    match value {
        Value::Null => JsVal::Null,
        Value::Bool(flag) => JsVal::Bool(*flag),
        Value::Number(number) => JsVal::Num(number.as_f64().unwrap_or(f64::NAN)),
        Value::String(text) => JsVal::Str(ascii(text)),
        Value::Array(items) => JsVal::Arr(items.iter().map(decode_value).collect()),
        Value::Object(map) => {
            if map.len() == 1 {
                if let Some(marker) = map.get("$undefined").and_then(Value::as_bool)
                    && marker
                {
                    return JsVal::Undef;
                }
                if let Some(number) = map.get("$num").and_then(Value::as_str) {
                    match number {
                        "NaN" => return JsVal::Num(f64::NAN),
                        "Infinity" => return JsVal::Num(f64::INFINITY),
                        "-Infinity" => return JsVal::Num(f64::NEG_INFINITY),
                        "-0" => return JsVal::Num(-0.0),
                        _ => {}
                    }
                }
                if let Some(Value::Array(units)) = map.get("$utf16") {
                    let mut collected = Vec::with_capacity(units.len());
                    let mut valid = true;
                    for unit in units {
                        match unit.as_u64().and_then(|n| u16::try_from(n).ok()) {
                            Some(unit) => collected.push(unit),
                            None => {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if valid {
                        return JsVal::Str(collected);
                    }
                }
                if let Some(Value::Object(inner)) = map.get("$object") {
                    return JsVal::Obj(decode_object_map(inner));
                }
            }
            JsVal::Obj(decode_object_map(map))
        }
    }
}

fn array_index_value(key: &[u16]) -> Option<u32> {
    if key.is_empty() || key.len() > 10 {
        return None;
    }
    if key.len() > 1 && key[0] == b'0' as u16 {
        return None;
    }
    let mut value = 0u64;
    for &unit in key {
        if !(b'0' as u16..=b'9' as u16).contains(&unit) {
            return None;
        }
        value = value * 10 + u64::from(unit - b'0' as u16);
        if value > 4_294_967_294 {
            return None;
        }
    }
    Some(value as u32)
}

fn ordered_indices(entries: &[(Vec<u16>, JsVal)]) -> Vec<usize> {
    let mut indexed: Vec<(u32, usize)> = Vec::new();
    let mut others: Vec<usize> = Vec::new();
    for (index, (key, _)) in entries.iter().enumerate() {
        if let Some(value) = array_index_value(key) {
            indexed.push((value, index));
        } else {
            others.push(index);
        }
    }
    indexed.sort_by_key(|(value, _)| *value);
    let mut out: Vec<usize> = indexed.into_iter().map(|(_, index)| index).collect();
    out.extend(others);
    out
}

fn encode_object(entries: &[(Vec<u16>, JsVal)]) -> Value {
    let order = ordered_indices(entries);
    let mut map = Map::new();
    for index in order {
        let (key, value) = &entries[index];
        let key_text = String::from_utf16(key).unwrap_or_else(|_| String::from_utf16_lossy(key));
        map.insert(key_text, encode_value(value));
    }
    let marker_shaped = map.len() == 1
        && map
            .keys()
            .next()
            .is_some_and(|key| MARKER_KEYS.contains(&key.as_str()));
    if marker_shaped {
        let mut wrapper = Map::new();
        wrapper.insert("$object".into(), Value::Object(map));
        Value::Object(wrapper)
    } else {
        Value::Object(map)
    }
}

fn encode_value(value: &JsVal) -> Value {
    match value {
        JsVal::Undef => json!({ "$undefined": true }),
        JsVal::Null => Value::Null,
        JsVal::Bool(flag) => Value::Bool(*flag),
        JsVal::Num(number) => number_value(*number),
        JsVal::Str(units) => utf16_value(units),
        JsVal::Arr(items) => Value::Array(items.iter().map(encode_value).collect()),
        JsVal::Obj(entries) => encode_object(entries),
    }
}

fn object_entries(value: &JsVal) -> Result<Vec<(Vec<u16>, JsVal)>, String> {
    match value {
        JsVal::Undef | JsVal::Null => {
            Err("TypeError: Cannot convert undefined or null to object".into())
        }
        JsVal::Num(_) | JsVal::Bool(_) => Ok(Vec::new()),
        JsVal::Str(units) => Ok(units
            .iter()
            .enumerate()
            .map(|(index, &unit)| (ascii(&index.to_string()), JsVal::Str(vec![unit])))
            .collect()),
        JsVal::Arr(items) => Ok(items
            .iter()
            .enumerate()
            .map(|(index, item)| (ascii(&index.to_string()), item.clone()))
            .collect()),
        JsVal::Obj(entries) => Ok(ordered_indices(entries)
            .into_iter()
            .map(|index| {
                let (key, item) = &entries[index];
                (key.clone(), item.clone())
            })
            .collect()),
    }
}

fn spread_entries(value: &JsVal) -> Vec<(Vec<u16>, JsVal)> {
    match value {
        JsVal::Undef | JsVal::Null => Vec::new(),
        _ => object_entries(value).unwrap_or_default(),
    }
}

fn get_prop(target: &JsVal, key: &str) -> Result<JsVal, String> {
    match target {
        JsVal::Null => Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        )),
        JsVal::Undef => Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        )),
        JsVal::Obj(entries) => Ok(obj_get(entries, &ascii(key))
            .cloned()
            .unwrap_or(JsVal::Undef)),
        JsVal::Arr(items) => {
            if key == "length" {
                Ok(JsVal::Num(items.len() as f64))
            } else {
                Ok(JsVal::Undef)
            }
        }
        JsVal::Str(units) => {
            if key == "length" {
                Ok(JsVal::Num(units.len() as f64))
            } else {
                Ok(JsVal::Undef)
            }
        }
        _ => Ok(JsVal::Undef),
    }
}

fn index_zero(value: &JsVal) -> JsVal {
    match value {
        JsVal::Arr(items) => items.first().cloned().unwrap_or(JsVal::Undef),
        JsVal::Obj(entries) => obj_get(entries, &ascii("0"))
            .cloned()
            .unwrap_or(JsVal::Undef),
        JsVal::Str(units) => units
            .first()
            .map(|&unit| JsVal::Str(vec![unit]))
            .unwrap_or(JsVal::Undef),
        _ => JsVal::Undef,
    }
}

fn parse_radix(text: &str, radix: u32) -> f64 {
    if text.is_empty() {
        return f64::NAN;
    }
    let mut value = 0.0f64;
    for byte in text.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'z' => byte - b'a' + 10,
            b'A'..=b'Z' => byte - b'A' + 10,
            _ => return f64::NAN,
        };
        if u32::from(digit) >= radix {
            return f64::NAN;
        }
        value = value * f64::from(radix) + f64::from(digit);
    }
    value
}

fn string_to_number_ascii(text: &str) -> f64 {
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(digits) = text.strip_prefix(prefix) {
            return parse_radix(digits, radix);
        }
    }
    let (negative, rest) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    if rest == "Infinity" {
        return if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    let bytes = rest.as_bytes();
    let mut index = 0usize;
    let mut int_digits = 0usize;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
        int_digits += 1;
    }
    let mut frac_digits = 0usize;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            frac_digits += 1;
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return f64::NAN;
    }
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            index += 1;
        }
        let exponent_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == exponent_start {
            return f64::NAN;
        }
    }
    if index != bytes.len() {
        return f64::NAN;
    }
    let (mantissa, exponent) = match rest.find(['e', 'E']) {
        Some(index) => (&rest[..index], Some(&rest[index..])),
        None => (rest, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => (int_part, frac_part),
        None => (mantissa, ""),
    };
    let mut normalized = String::new();
    if negative {
        normalized.push('-');
    }
    if int_part.is_empty() {
        normalized.push('0');
    } else {
        normalized.push_str(int_part);
    }
    if !frac_part.is_empty() {
        normalized.push('.');
        normalized.push_str(frac_part);
    } else if mantissa.contains('.') {
        normalized.push_str(".0");
    }
    if let Some(exponent) = exponent {
        normalized.push_str(exponent);
    }
    normalized.parse::<f64>().unwrap_or(f64::NAN)
}

fn string_units_to_number(units: &[u16]) -> f64 {
    let trimmed = trim_units(units);
    if trimmed.is_empty() {
        return 0.0;
    }
    let mut text = String::with_capacity(trimmed.len());
    for &unit in trimmed {
        if unit > 0x7f {
            return f64::NAN;
        }
        text.push(unit as u8 as char);
    }
    string_to_number_ascii(&text)
}

fn split_units(units: &[u16], separator: u16) -> Vec<Vec<u16>> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (index, &unit) in units.iter().enumerate() {
        if unit == separator {
            out.push(units[start..index].to_vec());
            start = index + 1;
        }
    }
    out.push(units[start..].to_vec());
    out
}

fn trim_trailing_slash_impl(value: &JsVal) -> Result<JsVal, String> {
    match value {
        JsVal::Str(units) => {
            let mut end = units.len();
            while end > 0 && units[end - 1] == b'/' as u16 {
                end -= 1;
            }
            Ok(JsVal::Str(units[..end].to_vec()))
        }
        JsVal::Null => Err("TypeError: Cannot read properties of null (reading 'replace')".into()),
        JsVal::Undef => {
            Err("TypeError: Cannot read properties of undefined (reading 'replace')".into())
        }
        _ => Err("TypeError: value.replace is not a function".into()),
    }
}

fn normalize_gemini_model_id_impl(model: &JsVal) -> Result<JsVal, String> {
    match model {
        JsVal::Str(units) => {
            let trimmed = trim_units(units);
            let prefix = ascii("models/");
            let rest = if trimmed.len() >= prefix.len() && trimmed[..prefix.len()] == prefix[..] {
                &trimmed[prefix.len()..]
            } else {
                trimmed
            };
            Ok(JsVal::Str(rest.to_vec()))
        }
        JsVal::Null => Err("TypeError: Cannot read properties of null (reading 'trim')".into()),
        JsVal::Undef => {
            Err("TypeError: Cannot read properties of undefined (reading 'trim')".into())
        }
        _ => Err("TypeError: model.trim is not a function".into()),
    }
}

fn build_system_prompt_impl(profile: &JsVal) -> Result<JsVal, String> {
    let prefix_value = get_prop(profile, "systemPromptPrefix")?;
    let custom_prefix = if is_nullish(&prefix_value) {
        None
    } else if let JsVal::Str(units) = &prefix_value {
        let trimmed = trim_units(units);
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_vec())
        }
    } else {
        return Err("TypeError: profile.systemPromptPrefix?.trim is not a function".into());
    };
    let mut out = Vec::new();
    if let Some(prefix) = custom_prefix {
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&ascii("\n\n"));
    }
    out.extend_from_slice(&ascii(SYSTEM_PROMPT_SUFFIX));
    Ok(JsVal::Str(out))
}

fn get_context_lines_spread(lines: &JsVal) -> Result<Vec<JsVal>, String> {
    match lines {
        JsVal::Arr(items) => Ok(items.clone()),
        JsVal::Str(units) => {
            let mut out = Vec::new();
            let mut index = 0usize;
            while index < units.len() {
                let unit = units[index];
                if (0xd800..=0xdbff).contains(&unit)
                    && index + 1 < units.len()
                    && (0xdc00..=0xdfff).contains(&units[index + 1])
                {
                    out.push(JsVal::Str(vec![unit, units[index + 1]]));
                    index += 2;
                } else {
                    out.push(JsVal::Str(vec![unit]));
                    index += 1;
                }
            }
            Ok(out)
        }
        _ => Err("TypeError: context.lines is not iterable".into()),
    }
}

fn with_terminal_context_impl(messages: &JsVal, context: &JsVal) -> Result<JsVal, String> {
    let mut copied = match messages {
        JsVal::Arr(items) => JsVal::Arr(items.clone()),
        JsVal::Str(_) => return Ok(messages.clone()),
        JsVal::Null => {
            return Err("TypeError: Cannot read properties of null (reading 'slice')".into());
        }
        JsVal::Undef => {
            return Err("TypeError: Cannot read properties of undefined (reading 'slice')".into());
        }
        _ => return Err("TypeError: messages.slice is not a function".into()),
    };
    let last = match &copied {
        JsVal::Arr(items) => items.last().cloned().unwrap_or(JsVal::Undef),
        _ => JsVal::Undef,
    };
    if !truthy(&last) {
        return Ok(copied);
    }
    let role = get_prop(&last, "role")?;
    if !strict_equals(&role, &str_val("user")) {
        return Ok(copied);
    }

    let tab_title = nullish_or(get_prop(context, "tabTitle")?, str_val("none"));
    let session_name = nullish_or(get_prop(context, "sessionName")?, str_val("none"));
    let username = get_prop(context, "username")?;
    let host_line = if truthy(&username) {
        let host = get_prop(context, "host")?;
        if truthy(&host) {
            let mut host_units = js_to_string(&username);
            host_units.push(b'@' as u16);
            host_units.extend(js_to_string(&host));
            JsVal::Str(host_units)
        } else {
            nullish_or(get_prop(context, "host")?, str_val("none"))
        }
    } else {
        nullish_or(get_prop(context, "host")?, str_val("none"))
    };
    let status = nullish_or(get_prop(context, "status")?, str_val("unknown"));
    let lines = get_prop(context, "lines")?;
    let lines_length = get_prop(&lines, "length")?;
    let max_lines = get_prop(context, "maxLines")?;

    let mut block_items: Vec<JsVal> = Vec::new();
    block_items.push(str_val("<terminal_context>"));
    block_items.push(JsVal::Str({
        let mut units = ascii("active_tab: ");
        units.extend(js_to_string(&tab_title));
        units
    }));
    block_items.push(JsVal::Str({
        let mut units = ascii("session: ");
        units.extend(js_to_string(&session_name));
        units
    }));
    block_items.push(JsVal::Str({
        let mut units = ascii("host: ");
        units.extend(js_to_string(&host_line));
        units
    }));
    block_items.push(JsVal::Str({
        let mut units = ascii("status: ");
        units.extend(js_to_string(&status));
        units
    }));
    block_items.push(JsVal::Str({
        let mut units = ascii("lines_included: ");
        units.extend(js_to_string(&lines_length));
        units.push(b'/' as u16);
        units.extend(js_to_string(&max_lines));
        units
    }));
    block_items.push(str_val("--- output ---"));
    block_items.extend(get_context_lines_spread(&lines)?);
    block_items.push(str_val("</terminal_context>"));

    let terminal_block = array_join(&block_items, &ascii("\n"));
    let last_content = get_prop(&last, "content")?;
    let mut new_content = terminal_block;
    new_content.extend_from_slice(&ascii("\n\n<user_request>\n"));
    new_content.extend(js_to_string(&last_content));
    new_content.extend_from_slice(&ascii("\n</user_request>"));

    let mut new_last_entries = spread_entries(&last);
    obj_set(
        &mut new_last_entries,
        ascii("content"),
        JsVal::Str(new_content),
    );
    if let JsVal::Arr(items) = &mut copied
        && let Some(slot) = items.last_mut()
    {
        *slot = js_obj(new_last_entries);
    }
    Ok(copied)
}

fn trim_method_content(value: &JsVal) -> Result<Vec<u16>, String> {
    match value {
        JsVal::Str(units) => Ok(trim_units(units).to_vec()),
        JsVal::Null => Err("TypeError: Cannot read properties of null (reading 'trim')".into()),
        JsVal::Undef => {
            Err("TypeError: Cannot read properties of undefined (reading 'trim')".into())
        }
        _ => Err("TypeError: message.content.trim is not a function".into()),
    }
}

fn normalize_chat_messages_impl(messages: &JsVal) -> Result<JsVal, String> {
    let mut normalized: Vec<JsVal> = Vec::new();
    match messages {
        JsVal::Arr(items) => {
            for message in items {
                let content_value = get_prop(message, "content")?;
                let content_units = trim_method_content(&content_value)?;
                if content_units.is_empty() {
                    continue;
                }
                let role = get_prop(message, "role")?;
                if let Some(previous) = normalized.last_mut() {
                    let previous_role = get_prop(previous, "role")?;
                    if strict_equals(&previous_role, &role) {
                        let previous_content = get_prop(previous, "content")?;
                        let mut merged_units = js_to_string(&previous_content);
                        merged_units.extend_from_slice(&ascii("\n\n"));
                        merged_units.extend_from_slice(&content_units);
                        if let JsVal::Obj(entries) = previous {
                            obj_set(entries, ascii("content"), JsVal::Str(merged_units));
                        }
                        continue;
                    }
                }
                normalized.push(js_obj(vec![
                    (ascii("role"), role),
                    (ascii("content"), JsVal::Str(content_units)),
                ]));
            }
        }
        JsVal::Str(units) => {
            if units.is_empty() {
                return Ok(JsVal::Arr(Vec::new()));
            }
            return Err("TypeError: Cannot read properties of undefined (reading 'trim')".into());
        }
        _ => return Err("TypeError: messages is not iterable".into()),
    }
    Ok(JsVal::Arr(normalized))
}

fn get_path_impl(data: &JsVal, path: &JsVal) -> Result<JsVal, String> {
    let units = match path {
        JsVal::Str(units) => units,
        JsVal::Null => {
            return Err("TypeError: Cannot read properties of null (reading 'split')".into());
        }
        JsVal::Undef => {
            return Err("TypeError: Cannot read properties of undefined (reading 'split')".into());
        }
        _ => return Err("TypeError: path.split is not a function".into()),
    };
    let mut current = data.clone();
    for segment in split_units(units, b'.' as u16) {
        if is_nullish(&current) {
            current = JsVal::Undef;
            continue;
        }
        current = match &current {
            JsVal::Arr(items) => {
                let number = string_units_to_number(&segment);
                if number.is_finite()
                    && number.fract() == 0.0
                    && number >= 0.0
                    && number < items.len() as f64
                {
                    items[number as usize].clone()
                } else {
                    JsVal::Undef
                }
            }
            JsVal::Obj(entries) => obj_get(entries, &segment).cloned().unwrap_or(JsVal::Undef),
            _ => JsVal::Undef,
        };
    }
    Ok(current)
}

fn deep_merge_impl(base: &JsVal, override_value: &JsVal) -> Result<JsVal, String> {
    let mut merged: Vec<(Vec<u16>, JsVal)> = Vec::new();
    for (key, value) in spread_entries(base) {
        obj_set(&mut merged, key, value);
    }
    for (key, value) in object_entries(override_value)? {
        let recurse =
            matches!(value, JsVal::Obj(_)) && matches!(obj_get(&merged, &key), Some(JsVal::Obj(_)));
        if recurse {
            let old = obj_get(&merged, &key).cloned().unwrap_or(JsVal::Undef);
            let nested = deep_merge_impl(&old, &value)?;
            obj_set(&mut merged, key, nested);
        } else {
            obj_set(&mut merged, key, value);
        }
    }
    Ok(JsVal::Obj(merged))
}

fn merge_payload_impl(payload: &JsVal, body_overrides: &JsVal) -> Result<JsVal, String> {
    let mut output: Vec<(Vec<u16>, JsVal)> = Vec::new();
    for (key, value) in spread_entries(payload) {
        obj_set(&mut output, key, value);
    }
    let body = get_prop(payload, "body")?;
    let merged = deep_merge_impl(&body, body_overrides)?;
    obj_set(&mut output, ascii("body"), merged);
    Ok(JsVal::Obj(output))
}

fn push_percent(out: &mut Vec<u16>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'%' as u16);
    out.push(HEX[(byte >> 4) as usize] as u16);
    out.push(HEX[(byte & 0x0f) as usize] as u16);
}

fn encode_uri_component(units: &[u16]) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < units.len() {
        let unit = units[index];
        let code_point: u32;
        if (0xd800..=0xdbff).contains(&unit) {
            if index + 1 >= units.len() || !(0xdc00..=0xdfff).contains(&units[index + 1]) {
                return Err("URIError: URI malformed".into());
            }
            code_point = 0x10000
                + (((u32::from(unit) - 0xd800) << 10) | (u32::from(units[index + 1]) - 0xdc00));
            index += 2;
        } else if (0xdc00..=0xdfff).contains(&unit) {
            return Err("URIError: URI malformed".into());
        } else {
            code_point = u32::from(unit);
            index += 1;
        }
        if code_point < 0x80 {
            let byte = code_point as u8;
            if byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                )
            {
                out.push(u16::from(byte));
            } else {
                push_percent(&mut out, byte);
            }
        } else {
            let character = char::from_u32(code_point).unwrap_or('\u{fffd}');
            let mut buffer = [0u8; 4];
            for &byte in character.encode_utf8(&mut buffer).as_bytes() {
                push_percent(&mut out, byte);
            }
        }
    }
    Ok(out)
}

fn build_headers(base: Vec<(&str, JsVal)>, custom_headers: &JsVal) -> JsVal {
    let mut entries = Vec::new();
    for (key, value) in base {
        obj_set(&mut entries, ascii(key), value);
    }
    for (key, value) in spread_entries(custom_headers) {
        obj_set(&mut entries, key, value);
    }
    JsVal::Obj(entries)
}

fn system_message(system_prompt: &JsVal) -> JsVal {
    js_obj(vec![
        (ascii("role"), str_val("system")),
        (ascii("content"), system_prompt.clone()),
    ])
}

fn messages_with_system(system_prompt: &JsVal, normalized: &JsVal) -> JsVal {
    let mut messages = vec![system_message(system_prompt)];
    if let JsVal::Arr(items) = normalized {
        messages.extend(items.clone());
    }
    JsVal::Arr(messages)
}

fn gemini_contents(normalized: &JsVal) -> Result<JsVal, String> {
    let JsVal::Arr(items) = normalized else {
        return Ok(JsVal::Arr(Vec::new()));
    };
    let mut contents = Vec::with_capacity(items.len());
    for message in items {
        let role = get_prop(message, "role")?;
        let content = get_prop(message, "content")?;
        let mapped_role = if strict_equals(&role, &str_val("assistant")) {
            str_val("model")
        } else {
            str_val("user")
        };
        let part = js_obj(vec![(ascii("text"), content)]);
        contents.push(js_obj(vec![
            (ascii("role"), mapped_role),
            (ascii("parts"), JsVal::Arr(vec![part])),
        ]));
    }
    Ok(JsVal::Arr(contents))
}

fn build_provider_payload_impl(
    profile: &JsVal,
    api_key: &JsVal,
    system_prompt: &JsVal,
    messages: &JsVal,
    custom_headers: &JsVal,
    custom_body: &JsVal,
) -> Result<JsVal, String> {
    let base_url_raw = get_prop(profile, "baseUrl")?;
    let base_url = match trim_trailing_slash_impl(&base_url_raw)? {
        JsVal::Str(units) => units,
        _ => Vec::new(),
    };
    let stream = get_prop(profile, "stream")?;
    let normalized = normalize_chat_messages_impl(messages)?;
    let provider = get_prop(profile, "provider")?;

    let payload = if strict_equals(&provider, &str_val("openai")) {
        let mut url = base_url.clone();
        url.extend(ascii("/chat/completions"));
        let mut authorization = ascii("Bearer ");
        authorization.extend(js_to_string(api_key));
        let headers = build_headers(
            vec![
                ("Content-Type", str_val("application/json")),
                ("Authorization", JsVal::Str(authorization)),
            ],
            custom_headers,
        );
        let body = js_obj(vec![
            (ascii("model"), get_prop(profile, "model")?),
            (
                ascii("messages"),
                messages_with_system(system_prompt, &normalized),
            ),
            (ascii("temperature"), get_prop(profile, "temperature")?),
            (ascii("max_tokens"), get_prop(profile, "maxTokens")?),
            (ascii("stream"), stream),
        ]);
        js_obj(vec![
            (ascii("url"), JsVal::Str(url)),
            (ascii("purpose"), str_val("chat completion")),
            (ascii("headers"), headers),
            (ascii("body"), body),
        ])
    } else if strict_equals(&provider, &str_val("anthropic")) {
        let mut url = base_url.clone();
        url.extend(ascii("/v1/messages"));
        let headers = build_headers(
            vec![
                ("Content-Type", str_val("application/json")),
                ("x-api-key", nullish_or(api_key.clone(), str_val(""))),
                ("anthropic-version", str_val("2023-06-01")),
            ],
            custom_headers,
        );
        let body = js_obj(vec![
            (ascii("model"), get_prop(profile, "model")?),
            (ascii("system"), system_prompt.clone()),
            (ascii("messages"), normalized),
            (ascii("temperature"), get_prop(profile, "temperature")?),
            (ascii("max_tokens"), get_prop(profile, "maxTokens")?),
            (ascii("stream"), stream),
        ]);
        js_obj(vec![
            (ascii("url"), JsVal::Str(url)),
            (ascii("purpose"), str_val("Claude message")),
            (ascii("headers"), headers),
            (ascii("body"), body),
        ])
    } else if strict_equals(&provider, &str_val("gemini")) {
        let stream_truthy = truthy(&stream);
        let method = if stream_truthy {
            "streamGenerateContent"
        } else {
            "generateContent"
        };
        let query = if stream_truthy { "?alt=sse" } else { "" };
        let model_value = get_prop(profile, "model")?;
        let model = normalize_gemini_model_id_impl(&model_value)?;
        let JsVal::Str(model_units) = model else {
            return Err("TypeError: model.trim is not a function".into());
        };
        let encoded_model = encode_uri_component(&model_units)?;
        let mut url = base_url.clone();
        url.extend(ascii("/v1beta/models/"));
        url.extend(encoded_model);
        url.push(b':' as u16);
        url.extend(ascii(method));
        url.extend(ascii(query));
        let headers = build_headers(
            vec![
                ("Content-Type", str_val("application/json")),
                ("x-goog-api-key", nullish_or(api_key.clone(), str_val(""))),
            ],
            custom_headers,
        );
        let system_instruction = js_obj(vec![(
            ascii("parts"),
            JsVal::Arr(vec![js_obj(vec![(ascii("text"), system_prompt.clone())])]),
        )]);
        let generation_config = js_obj(vec![
            (ascii("temperature"), get_prop(profile, "temperature")?),
            (ascii("maxOutputTokens"), get_prop(profile, "maxTokens")?),
        ]);
        let body = js_obj(vec![
            (ascii("system_instruction"), system_instruction),
            (ascii("contents"), gemini_contents(&normalized)?),
            (ascii("generationConfig"), generation_config),
        ]);
        js_obj(vec![
            (ascii("url"), JsVal::Str(url)),
            (ascii("purpose"), str_val("Gemini content generation")),
            (ascii("headers"), headers),
            (ascii("body"), body),
        ])
    } else {
        let mut url = base_url;
        url.extend(ascii("/api/chat"));
        let headers = build_headers(
            vec![("Content-Type", str_val("application/json"))],
            custom_headers,
        );
        let body = js_obj(vec![
            (ascii("model"), get_prop(profile, "model")?),
            (
                ascii("messages"),
                messages_with_system(system_prompt, &normalized),
            ),
            (
                ascii("options"),
                js_obj(vec![
                    (ascii("temperature"), get_prop(profile, "temperature")?),
                    (ascii("num_predict"), get_prop(profile, "maxTokens")?),
                ]),
            ),
            (ascii("stream"), stream),
        ]);
        js_obj(vec![
            (ascii("url"), JsVal::Str(url)),
            (ascii("purpose"), str_val("Ollama chat")),
            (ascii("headers"), headers),
            (ascii("body"), body),
        ])
    };
    merge_payload_impl(&payload, custom_body)
}

// ---- JSON text parsing for parseStreamPayload ------------------------------------------------

struct JsonParser<'a> {
    units: &'a [u16],
    position: usize,
}

impl<'a> JsonParser<'a> {
    fn new(units: &'a [u16]) -> Self {
        Self { units, position: 0 }
    }

    fn peek(&self) -> Option<u16> {
        self.units.get(self.position).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(0x20 | 0x09 | 0x0a | 0x0d)) {
            self.position += 1;
        }
    }

    fn parse_literal(&mut self, text: &str, value: JsVal) -> Option<JsVal> {
        let expected = ascii(text);
        if self.position + expected.len() > self.units.len() {
            return None;
        }
        if self.units[self.position..self.position + expected.len()] != expected[..] {
            return None;
        }
        self.position += expected.len();
        Some(value)
    }

    fn parse_string(&mut self) -> Option<Vec<u16>> {
        if self.peek() != Some(0x22) {
            return None;
        }
        self.position += 1;
        let mut out = Vec::new();
        loop {
            let unit = self.peek()?;
            self.position += 1;
            if unit == 0x22 {
                return Some(out);
            }
            if unit < 0x20 {
                return None;
            }
            if unit == 0x5c {
                let escape = self.peek()?;
                self.position += 1;
                match escape {
                    0x22 => out.push(0x22),
                    0x5c => out.push(0x5c),
                    0x2f => out.push(0x2f),
                    0x62 => out.push(0x08),
                    0x66 => out.push(0x0c),
                    0x6e => out.push(0x0a),
                    0x72 => out.push(0x0d),
                    0x74 => out.push(0x09),
                    0x75 => {
                        if self.position + 4 > self.units.len() {
                            return None;
                        }
                        let mut value = 0u32;
                        for offset in 0..4 {
                            let digit = self.units[self.position + offset];
                            let digit_value = match digit {
                                0x30..=0x39 => u32::from(digit - 0x30),
                                0x41..=0x46 => u32::from(digit - 0x41 + 10),
                                0x61..=0x66 => u32::from(digit - 0x61 + 10),
                                _ => return None,
                            };
                            value = value * 16 + digit_value;
                        }
                        self.position += 4;
                        out.push(value as u16);
                    }
                    _ => return None,
                }
            } else {
                out.push(unit);
            }
        }
    }

    fn parse_number(&mut self) -> Option<JsVal> {
        let start = self.position;
        if self.peek() == Some(0x2d) {
            self.position += 1;
        }
        match self.peek()? {
            0x30 => {
                self.position += 1;
                if matches!(self.peek(), Some(0x30..=0x39)) {
                    return None;
                }
            }
            0x31..=0x39 => {
                self.position += 1;
                while matches!(self.peek(), Some(0x30..=0x39)) {
                    self.position += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(0x2e) {
            self.position += 1;
            if !matches!(self.peek(), Some(0x30..=0x39)) {
                return None;
            }
            while matches!(self.peek(), Some(0x30..=0x39)) {
                self.position += 1;
            }
        }
        if matches!(self.peek(), Some(0x65 | 0x45)) {
            self.position += 1;
            if matches!(self.peek(), Some(0x2b | 0x2d)) {
                self.position += 1;
            }
            if !matches!(self.peek(), Some(0x30..=0x39)) {
                return None;
            }
            while matches!(self.peek(), Some(0x30..=0x39)) {
                self.position += 1;
            }
        }
        let text = String::from_utf16(&self.units[start..self.position]).ok()?;
        let number = text.parse::<f64>().ok()?;
        Some(JsVal::Num(number))
    }

    fn parse_array(&mut self) -> Option<JsVal> {
        self.position += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(0x5d) {
            self.position += 1;
            return Some(JsVal::Arr(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.parse_value()?);
            self.skip_whitespace();
            match self.peek()? {
                0x2c => {
                    self.position += 1;
                }
                0x5d => {
                    self.position += 1;
                    return Some(JsVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsVal> {
        self.position += 1;
        let mut entries: Vec<(Vec<u16>, JsVal)> = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(0x7d) {
            self.position += 1;
            return Some(JsVal::Obj(entries));
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.peek() != Some(0x3a) {
                return None;
            }
            self.position += 1;
            self.skip_whitespace();
            let value = self.parse_value()?;
            obj_set(&mut entries, key, value);
            self.skip_whitespace();
            match self.peek()? {
                0x2c => {
                    self.position += 1;
                }
                0x7d => {
                    self.position += 1;
                    return Some(JsVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_value(&mut self) -> Option<JsVal> {
        match self.peek()? {
            0x7b => self.parse_object(),
            0x5b => self.parse_array(),
            0x22 => self.parse_string().map(JsVal::Str),
            0x74 => self.parse_literal("true", JsVal::Bool(true)),
            0x66 => self.parse_literal("false", JsVal::Bool(false)),
            0x6e => self.parse_literal("null", JsVal::Null),
            0x2d | 0x30..=0x39 => self.parse_number(),
            _ => None,
        }
    }
}

fn parse_json_text(units: &[u16]) -> Option<JsVal> {
    let mut parser = JsonParser::new(units);
    parser.skip_whitespace();
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    if parser.position != units.len() {
        return None;
    }
    Some(value)
}

fn extract_stream_payload(provider: &JsVal, data: &JsVal) -> Result<JsVal, String> {
    if strict_equals(provider, &str_val("openai")) {
        let choices = get_prop(data, "choices")?;
        if is_nullish(&choices) {
            return Ok(str_val(""));
        }
        let first = index_zero(&choices);
        if is_nullish(&first) {
            return Ok(str_val(""));
        }
        let delta = get_prop(&first, "delta")?;
        if is_nullish(&delta) {
            return Ok(str_val(""));
        }
        let content = get_prop(&delta, "content")?;
        if is_nullish(&content) {
            Ok(str_val(""))
        } else {
            Ok(content)
        }
    } else if strict_equals(provider, &str_val("anthropic")) {
        let event_type = get_prop(data, "type")?;
        if !strict_equals(&event_type, &str_val("content_block_delta")) {
            return Ok(str_val(""));
        }
        let delta = get_prop(data, "delta")?;
        if is_nullish(&delta) {
            return Ok(str_val(""));
        }
        let text = get_prop(&delta, "text")?;
        if is_nullish(&text) {
            Ok(str_val(""))
        } else {
            Ok(text)
        }
    } else if strict_equals(provider, &str_val("gemini")) {
        let candidates = get_prop(data, "candidates")?;
        if is_nullish(&candidates) {
            return Ok(str_val(""));
        }
        let first = index_zero(&candidates);
        if is_nullish(&first) {
            return Ok(str_val(""));
        }
        let content = get_prop(&first, "content")?;
        if is_nullish(&content) {
            return Ok(str_val(""));
        }
        let parts = get_prop(&content, "parts")?;
        if is_nullish(&parts) {
            return Ok(str_val(""));
        }
        let JsVal::Arr(items) = parts else {
            return Err("TypeError: parts.map is not a function".into());
        };
        let mut mapped = Vec::with_capacity(items.len());
        for part in &items {
            let text = get_prop(part, "text")?;
            mapped.push(nullish_or(text, str_val("")));
        }
        Ok(JsVal::Str(array_join(&mapped, &[])))
    } else {
        let message = get_prop(data, "message")?;
        let first = if is_nullish(&message) {
            JsVal::Undef
        } else {
            get_prop(&message, "content")?
        };
        if !is_nullish(&first) {
            return Ok(first);
        }
        let response = get_prop(data, "response")?;
        if !is_nullish(&response) {
            return Ok(response);
        }
        Ok(str_val(""))
    }
}

fn parse_stream_payload_impl(provider: &JsVal, json_text: &JsVal) -> Result<JsVal, String> {
    let units = match json_text {
        JsVal::Str(units) => units.clone(),
        _ => js_to_string(json_text),
    };
    let Some(data) = parse_json_text(&units) else {
        return Ok(str_val(""));
    };
    match extract_stream_payload(provider, &data) {
        Ok(value) => Ok(value),
        Err(_) => Ok(str_val("")),
    }
}

fn parse_stream_line_impl(provider: &JsVal, line: &JsVal) -> Result<JsVal, String> {
    let units = match line {
        JsVal::Str(units) => units,
        JsVal::Null => {
            return Err("TypeError: Cannot read properties of null (reading 'trim')".into());
        }
        JsVal::Undef => {
            return Err("TypeError: Cannot read properties of undefined (reading 'trim')".into());
        }
        _ => return Err("TypeError: line.trim is not a function".into()),
    };
    let trimmed = trim_units(units);
    if trimmed.is_empty()
        || units_eq_ascii(trimmed, "data: [DONE]")
        || units_eq_ascii(trimmed, "[DONE]")
    {
        return Ok(str_val(""));
    }
    let json_units = if starts_with_ascii(trimmed, "data:") {
        trim_units(&trimmed[5..]).to_vec()
    } else {
        trimmed.to_vec()
    };
    if json_units.is_empty() || units_eq_ascii(&json_units, "[DONE]") {
        return Ok(str_val(""));
    }
    parse_stream_payload_impl(provider, &JsVal::Str(json_units))
}

// ---- public transport API --------------------------------------------------------------------

fn encode_result(result: Result<JsVal, String>) -> Result<Value, String> {
    result.map(|value| encode_value(&value))
}

pub fn build_system_prompt(profile: &Value) -> Result<Value, String> {
    encode_result(build_system_prompt_impl(&decode_value(profile)))
}

pub fn with_terminal_context(messages: &Value, context: &Value) -> Result<Value, String> {
    encode_result(with_terminal_context_impl(
        &decode_value(messages),
        &decode_value(context),
    ))
}

pub fn build_provider_payload(
    profile: &Value,
    api_key: &Value,
    system_prompt: &Value,
    messages: &Value,
    custom_headers: &Value,
    custom_body: &Value,
) -> Result<Value, String> {
    encode_result(build_provider_payload_impl(
        &decode_value(profile),
        &decode_value(api_key),
        &decode_value(system_prompt),
        &decode_value(messages),
        &decode_value(custom_headers),
        &decode_value(custom_body),
    ))
}

pub fn parse_stream_line(provider: &Value, line: &Value) -> Result<Value, String> {
    encode_result(parse_stream_line_impl(
        &decode_value(provider),
        &decode_value(line),
    ))
}

pub fn get_path(data: &Value, path: &Value) -> Result<Value, String> {
    encode_result(get_path_impl(&decode_value(data), &decode_value(path)))
}

pub fn trim_trailing_slash(value: &Value) -> Result<Value, String> {
    encode_result(trim_trailing_slash_impl(&decode_value(value)))
}
