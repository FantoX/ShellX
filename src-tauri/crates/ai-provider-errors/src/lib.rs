use serde_json::{Map, Value};

#[derive(Clone, Debug)]
enum JsVal {
    Undef,
    Null,
    Bool(bool),
    Num(f64),
    BigInt(Vec<u16>),
    Str(Vec<u16>),
    Arr(Vec<JsVal>),
    Obj(Vec<(Vec<u16>, JsVal)>),
}

fn ascii(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn units_eq_ascii(units: &[u16], text: &str) -> bool {
    units == ascii(text)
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
    if number.fract() == 0.0 && number.abs() < (1u64 << 53) as f64 {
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

fn truthy(value: &JsVal) -> bool {
    match value {
        JsVal::Undef | JsVal::Null => false,
        JsVal::Bool(flag) => *flag,
        JsVal::Num(number) => *number != 0.0 && !number.is_nan(),
        JsVal::BigInt(units) => !units.is_empty() && !units_eq_ascii(units, "0"),
        JsVal::Str(units) => !units.is_empty(),
        JsVal::Arr(_) | JsVal::Obj(_) => true,
    }
}

fn array_join(items: &[JsVal], separator: &[u16]) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.extend_from_slice(separator);
        }
        if !matches!(item, JsVal::Undef | JsVal::Null) {
            out.extend(js_to_string(item)?);
        }
    }
    Ok(out)
}

fn js_to_string(value: &JsVal) -> Result<Vec<u16>, String> {
    match value {
        JsVal::Undef => Ok(ascii("undefined")),
        JsVal::Null => Ok(ascii("null")),
        JsVal::Bool(true) => Ok(ascii("true")),
        JsVal::Bool(false) => Ok(ascii("false")),
        JsVal::Num(number) => Ok(ascii(&js_number_to_string(*number))),
        JsVal::BigInt(units) => Ok(units.clone()),
        JsVal::Str(units) => Ok(units.clone()),
        JsVal::Arr(items) => array_join(items, &ascii(",")),
        JsVal::Obj(entries) => {
            if entries
                .iter()
                .any(|(key, _)| units_eq_ascii(key, "toString"))
            {
                return Err("TypeError: Cannot convert object to primitive value".into());
            }
            Ok(ascii("[object Object]")) // recorded-literal: ordinary plain object ToString tag.
        }
    }
}

fn provider_label(provider: &JsVal) -> Vec<u16> {
    if let JsVal::Str(units) = provider {
        if units_eq_ascii(units, "openai") {
            return ascii("OpenAI");
        }
        if units_eq_ascii(units, "anthropic") {
            return ascii("Claude");
        }
        if units_eq_ascii(units, "gemini") {
            return ascii("Gemini");
        }
        if units_eq_ascii(units, "ollama") {
            return ascii("Ollama");
        }
    }
    ascii("AI provider")
}

fn provider_is_ollama(provider: &JsVal) -> bool {
    matches!(provider, JsVal::Str(units) if units_eq_ascii(units, "ollama"))
}

fn trim_trailing_slash(base_url: &JsVal) -> Result<Vec<u16>, String> {
    match base_url {
        JsVal::Str(units) => {
            let mut end = units.len();
            while end > 0 && units[end - 1] == b'/' as u16 {
                end -= 1;
            }
            Ok(units[..end].to_vec())
        }
        JsVal::Null => Err("TypeError: Cannot read properties of null (reading 'replace')".into()),
        JsVal::Undef => {
            Err("TypeError: Cannot read properties of undefined (reading 'replace')".into())
        }
        _ => Err("TypeError: value.replace is not a function".into()),
    }
}

fn http_detail(body: &JsVal) -> Result<Vec<u16>, String> {
    let units = match body {
        JsVal::Str(units) => units,
        JsVal::Null => {
            return Err("TypeError: Cannot read properties of null (reading 'trim')".into());
        }
        JsVal::Undef => {
            return Err("TypeError: Cannot read properties of undefined (reading 'trim')".into());
        }
        _ => return Err("TypeError: body.trim is not a function".into()),
    };
    let trimmed = trim_units(units);
    let mut collapsed = Vec::with_capacity(trimmed.len());
    let mut in_space = false;
    for &unit in trimmed {
        if is_js_space_unit(unit) {
            if !in_space {
                collapsed.push(b' ' as u16);
                in_space = true;
            }
        } else {
            in_space = false;
            collapsed.push(unit);
        }
    }
    if collapsed.len() > 500 {
        collapsed.truncate(500);
    }
    Ok(collapsed)
}

fn ascii_lower(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

fn contains_ascii_ci(haystack: &[u16], needle: &str) -> bool {
    let needle: Vec<u16> = needle
        .bytes()
        .map(|byte| ascii_lower(u16::from(byte)))
        .collect();
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    for start in 0..=haystack.len() - needle.len() {
        if needle
            .iter()
            .enumerate()
            .all(|(offset, &expected)| ascii_lower(haystack[start + offset]) == expected)
        {
            return true;
        }
    }
    false
}

fn format_http_error_message_impl(
    provider: &JsVal,
    purpose: &JsVal,
    status: &JsVal,
    body: &JsVal,
) -> Result<Vec<u16>, String> {
    let detail = http_detail(body)?;
    let mut out = provider_label(provider);
    out.push(b' ' as u16);
    out.extend(js_to_string(purpose)?);
    out.extend(ascii(" failed with HTTP "));
    out.extend(js_to_string(status)?);
    out.push(b'.' as u16);
    if !detail.is_empty() {
        out.extend(ascii(" Response: "));
        out.extend(detail);
    }
    Ok(out)
}

fn format_network_error_message_impl(
    provider: &JsVal,
    base_url: &JsVal,
    purpose: &JsVal,
    cause: &JsVal,
    code: &JsVal,
) -> Result<Vec<u16>, String> {
    let label = provider_label(provider);
    let normalized_base_url = trim_trailing_slash(base_url)?;
    if provider_is_ollama(provider) {
        let mut combined = js_to_string(cause)?;
        combined.push(b' ' as u16);
        combined.extend(js_to_string(code)?);
        if contains_ascii_ci(&combined, "ECONNREFUSED")
            || contains_ascii_ci(&combined, "fetch failed")
        {
            let mut out = ascii("Ollama is not reachable at ");
            out.extend(normalized_base_url);
            out.extend(ascii(
                ". Start Ollama or select and save a cloud AI profile before sending chat.",
            ));
            return Ok(out);
        }
    }
    let mut out = label;
    out.push(b' ' as u16);
    out.extend(js_to_string(purpose)?);
    out.extend(ascii(" could not reach "));
    out.extend(normalized_base_url);
    out.extend(ascii(". "));
    if truthy(code) {
        out.extend(js_to_string(code)?);
        out.extend(ascii(": "));
    }
    out.extend(js_to_string(cause)?);
    Ok(out)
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
        Value::String(text) => JsVal::Str(text.encode_utf16().collect()),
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
                if let Some(bigint) = map.get("$bigint").and_then(Value::as_str) {
                    return JsVal::BigInt(ascii(bigint));
                }
                if let Some(Value::Object(inner)) = map.get("$object") {
                    return JsVal::Obj(decode_object_map(inner));
                }
            }
            JsVal::Obj(decode_object_map(map))
        }
    }
}

pub fn format_http_error_message(
    provider: &Value,
    purpose: &Value,
    status: &Value,
    body: &Value,
) -> Result<Value, String> {
    format_http_error_message_impl(
        &decode_value(provider),
        &decode_value(purpose),
        &decode_value(status),
        &decode_value(body),
    )
    .map(|units| utf16_value(&units))
}

pub fn format_network_error_message(
    provider: &Value,
    base_url: &Value,
    purpose: &Value,
    cause: &Value,
    code: &Value,
) -> Result<Value, String> {
    format_network_error_message_impl(
        &decode_value(provider),
        &decode_value(base_url),
        &decode_value(purpose),
        &decode_value(cause),
        &decode_value(code),
    )
    .map(|units| utf16_value(&units))
}
