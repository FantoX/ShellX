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
    object_marker(value, "$undefined").is_some_and(Value::is_boolean)
}

fn plain_object(value: &Value) -> Option<&Map<String, Value>> {
    match value {
        Value::Object(object) => {
            if object.len() == 1
                && let Some(inner) = object.get("$object")
                && let Value::Object(target) = inner
            {
                Some(target)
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
        _ => object_marker(value, "$utf16")?
            .as_array()?
            .iter()
            .map(|unit| unit.as_u64().and_then(|unit| u16::try_from(unit).ok()))
            .collect(),
    }
}

fn js_string_value(units: &[u16]) -> Value {
    match String::from_utf16(units) {
        Ok(text) => Value::String(text),
        Err(_) => json!({ "$utf16": units }),
    }
}

fn js_number_value(value: f64) -> Value {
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

fn js_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        _ => match object_marker(value, "$num")?.as_str()? {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            "-0" => Some(-0.0),
            other => other.parse::<f64>().ok(),
        },
    }
}

fn is_js_space(unit: u16) -> bool {
    matches!(
        unit,
        0x0009..=0x000D
            | 0x0020
            | 0x00A0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
            | 0xFEFF // recorded-literal: ECMAScript trim whitespace includes U+FEFF.
    )
}

fn trim_units(units: &[u16]) -> &[u16] {
    let mut start = 0;
    let mut end = units.len();
    while start < end && is_js_space(units[start]) {
        start += 1;
    }
    while end > start && is_js_space(units[end - 1]) {
        end -= 1;
    }
    &units[start..end]
}

fn js_to_string_units(value: &Value) -> Vec<u16> {
    if is_undef(value) || matches!(value, Value::Null) {
        return Vec::new();
    }
    if let Some(units) = as_js_string_units(value) {
        return units;
    }
    if let Some(number) = js_number(value) {
        return js_number_to_string(number).encode_utf16().collect();
    }
    match value {
        Value::Bool(true) => "true".encode_utf16().collect(),
        Value::Bool(false) => "false".encode_utf16().collect(),
        Value::Array(items) => {
            let mut out = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(u16::from(b','));
                }
                if !is_undef(item) && !matches!(item, Value::Null) {
                    out.extend(js_to_string_units(item));
                }
            }
            out
        }
        Value::Object(_) => "[object Object]".encode_utf16().collect(),
        _ => Vec::new(),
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
    if number.fract() == 0.0 && number.abs() < 2f64.powi(53) {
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

fn parse_radix_f64(digits: &[u8], bits_per_digit: u32) -> f64 {
    let mut first = 0;
    while first < digits.len() && digits[first] == 0 {
        first += 1;
    }
    let digits = &digits[first..];
    if digits.is_empty() {
        return 0.0;
    }
    let leading = digits[0];
    let first_bits = 8 - leading.leading_zeros();
    let total_bits = first_bits as u64 + u64::from(bits_per_digit) * (digits.len() as u64 - 1);
    if total_bits > 1024 {
        return f64::INFINITY;
    }
    if total_bits <= 53 {
        let mut value = 0u64;
        for &digit in digits {
            value = value * (1u64 << bits_per_digit) + u64::from(digit);
        }
        return value as f64;
    }
    let mut bits = Vec::with_capacity((total_bits as usize).min(1024));
    for (index, &digit) in digits.iter().enumerate() {
        let width = if index == 0 {
            first_bits
        } else {
            bits_per_digit
        };
        for shift in (0..width).rev() {
            bits.push((digit >> shift) & 1);
        }
    }
    let mut significand = 0u64;
    for &bit in &bits[..53] {
        significand = (significand << 1) | u64::from(bit);
    }
    let round_bit = bits[53] == 1;
    let sticky = bits[54..].contains(&1);
    if round_bit && (sticky || significand & 1 == 1) {
        significand += 1;
    }
    let exponent = total_bits as i32 - 1;
    (significand as f64) * 2f64.powi(exponent - 52)
}

fn valid_decimal(bytes: &[u8]) -> bool {
    let mut index = 0;
    let mut int_digits = 0;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
        int_digits += 1;
    }
    let mut frac_digits = 0;
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            frac_digits += 1;
        }
    }
    if int_digits + frac_digits == 0 {
        return false;
    }
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            index += 1;
        }
        let mut exp_digits = 0;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            exp_digits += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }
    index == bytes.len()
}

fn normalize_decimal(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(index) => (&text[..index], &text[index..]),
        None => (&text[..], ""),
    };
    let mut out = String::new();
    if mantissa.starts_with('.') {
        out.push('0');
    }
    out.push_str(mantissa);
    if mantissa.ends_with('.') {
        out.push('0');
    }
    out.push_str(exponent);
    out
}

fn js_string_to_number(units: &[u16]) -> f64 {
    let trimmed = trim_units(units);
    if trimmed.is_empty() {
        return 0.0;
    }
    if !trimmed.iter().all(|&unit| unit < 128) {
        return f64::NAN;
    }
    let bytes: Vec<u8> = trimmed.iter().map(|&unit| unit as u8).collect();
    let (negative, body) = match bytes.first() {
        Some(b'+') => (false, &bytes[1..]),
        Some(b'-') => (true, &bytes[1..]),
        _ => (false, &bytes[..]),
    };
    if body.is_empty() {
        return f64::NAN;
    }
    if body == b"Infinity" {
        return if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    if let Some(rest) = body
        .strip_prefix(b"0x")
        .or_else(|| body.strip_prefix(b"0X"))
    {
        if bytes
            .first()
            .is_some_and(|&byte| matches!(byte, b'+' | b'-'))
        {
            return f64::NAN;
        }
        if rest.is_empty() || !rest.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return f64::NAN;
        }
        let digits: Vec<u8> = rest
            .iter()
            .map(|byte| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => 0,
            })
            .collect();
        return parse_radix_f64(&digits, 4);
    }
    if let Some(rest) = body
        .strip_prefix(b"0b")
        .or_else(|| body.strip_prefix(b"0B"))
    {
        if bytes
            .first()
            .is_some_and(|&byte| matches!(byte, b'+' | b'-'))
        {
            return f64::NAN;
        }
        if rest.is_empty() || !rest.iter().all(|byte| matches!(byte, b'0' | b'1')) {
            return f64::NAN;
        }
        let digits: Vec<u8> = rest.iter().map(|byte| byte - b'0').collect();
        return parse_radix_f64(&digits, 1);
    }
    if let Some(rest) = body
        .strip_prefix(b"0o")
        .or_else(|| body.strip_prefix(b"0O"))
    {
        if bytes
            .first()
            .is_some_and(|&byte| matches!(byte, b'+' | b'-'))
        {
            return f64::NAN;
        }
        if rest.is_empty() || !rest.iter().all(|byte| matches!(byte, b'0'..=b'7')) {
            return f64::NAN;
        }
        let digits: Vec<u8> = rest.iter().map(|byte| byte - b'0').collect();
        return parse_radix_f64(&digits, 3);
    }
    if !valid_decimal(body) {
        return f64::NAN;
    }
    let normalized = normalize_decimal(body);
    let text = if negative {
        format!("-{normalized}")
    } else {
        normalized
    };
    text.parse::<f64>().unwrap_or(f64::NAN)
}

fn js_to_number(value: &Value) -> f64 {
    if is_undef(value) {
        return f64::NAN;
    }
    if let Some(number) = js_number(value) {
        return number;
    }
    if let Some(units) = as_js_string_units(value) {
        return js_string_to_number(&units);
    }
    match value {
        Value::Null => 0.0,
        Value::Bool(true) => 1.0,
        Value::Bool(false) => 0.0,
        Value::Number(number) => number.as_f64().unwrap_or(f64::NAN),
        Value::Array(_) | Value::Object(_) => js_string_to_number(&js_to_string_units(value)),
        _ => f64::NAN,
    }
}

fn to_fixed_1_f64(value: f64) -> f64 {
    if value.is_nan() || value.is_infinite() {
        return value;
    }
    if value.abs() >= 1e21 {
        return value;
    }
    if value == 0.0 {
        return 0.0;
    }
    let negative = value < 0.0;
    let magnitude = value.abs();
    let bits = magnitude.to_bits();
    let exponent_bits = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mantissa, exponent) = if exponent_bits == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exponent_bits - 1023 - 52)
    };
    let numerator = u128::from(mantissa) * 10u128;
    let rounded: u128 = if exponent >= 0 {
        numerator.checked_shl(exponent as u32).unwrap_or(u128::MAX)
    } else {
        let shift = (-exponent) as u32;
        if shift >= 128 {
            0
        } else {
            let quotient = numerator >> shift;
            let rem_mask = (1u128 << shift) - 1;
            let remainder = numerator & rem_mask;
            let half = 1u128 << (shift - 1);
            if remainder >= half {
                quotient + 1
            } else {
                quotient
            }
        }
    };
    let integer = rounded / 10;
    let digit = rounded % 10;
    let text = if rounded == 0 && !negative {
        "0.0".to_string()
    } else {
        format!("{}{integer}.{digit}", if negative { "-" } else { "" })
    };
    text.parse::<f64>().unwrap_or(value)
}

fn math_max(left: f64, right: f64) -> f64 {
    if left.is_nan() || right.is_nan() {
        return f64::NAN;
    }
    if left == 0.0 && right == 0.0 {
        return if left.is_sign_positive() || right.is_sign_positive() {
            0.0
        } else {
            -0.0
        };
    }
    if left > right { left } else { right }
}

fn math_round(value: f64) -> f64 {
    if value.is_nan() || value.is_infinite() || value == 0.0 {
        return value;
    }
    if value >= 4503599627370496.0 || value <= -4503599627370496.0 {
        return value;
    }
    let floor = value.floor();
    let rounded = if value - floor < 0.5 {
        floor
    } else {
        floor + 1.0
    };
    if rounded == 0.0 && value.is_sign_negative() {
        -0.0
    } else {
        rounded
    }
}

fn non_negative_number(value: &Value) -> Option<f64> {
    let numeric = js_to_number(value);
    if !numeric.is_finite() {
        return None;
    }
    Some(math_max(0.0, to_fixed_1_f64(numeric)))
}

fn clamp_percent(value: &Value) -> f64 {
    let numeric = js_to_number(value);
    if !numeric.is_finite() {
        return 0.0;
    }
    let rounded = to_fixed_1_f64(numeric);
    let clamped = math_max(0.0, rounded);
    if clamped > 100.0 { 100.0 } else { clamped }
}

fn parse_integer_value(value: &Value) -> Option<f64> {
    let numeric = js_to_number(value);
    if !numeric.is_finite() || numeric.fract() != 0.0 || numeric < 0.0 {
        return None;
    }
    Some(numeric)
}

fn js_truthy(value: &Value) -> bool {
    if is_undef(value) || matches!(value, Value::Null) {
        return false;
    }
    if let Some(number) = js_number(value) {
        return number != 0.0 && !number.is_nan();
    }
    if let Some(units) = as_js_string_units(value) {
        return !units.is_empty();
    }
    match value {
        Value::Bool(flag) => *flag,
        Value::Array(_) | Value::Object(_) => true,
        _ => true,
    }
}

fn get_prop(value: &Value, key: &str) -> Result<Value, String> {
    if matches!(value, Value::Null) {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        ));
    }
    if is_undef(value) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        ));
    }
    if let Some(units) = as_js_string_units(value) {
        if !key.is_empty()
            && key.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(index) = key.parse::<usize>()
        {
            if index < units.len() {
                return Ok(js_string_value(&units[index..index + 1]));
            }
            return Ok(undef());
        }
        return Ok(undef());
    }
    if let Value::Array(items) = value {
        if !key.is_empty()
            && key.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(index) = key.parse::<usize>()
        {
            return Ok(items.get(index).cloned().unwrap_or_else(undef));
        }
        return Ok(undef());
    }
    if let Some(object) = plain_object(value) {
        return Ok(object.get(key).cloned().unwrap_or_else(undef));
    }
    Ok(undef())
}

fn require_output_units(value: &Value) -> Result<Vec<u16>, String> {
    if matches!(value, Value::Null) {
        return Err("TypeError: Cannot read properties of null (reading 'split')".into());
    }
    if is_undef(value) {
        return Err("TypeError: Cannot read properties of undefined (reading 'split')".into());
    }
    as_js_string_units(value).ok_or_else(|| {
        "TypeError: output.split is not a function or its return value is not iterable".into()
    })
}

fn next_line(units: &[u16], start: usize) -> (&[u16], usize) {
    match units[start..].iter().position(|&unit| unit == 10) {
        Some(length) => {
            let newline = start + length;
            let end = if newline > start && units[newline - 1] == 13 {
                newline - 1
            } else {
                newline
            };
            (&units[start..end], newline + 1)
        }
        None => (&units[start..], units.len()),
    }
}

fn for_each_line(units: &[u16], mut visit: impl FnMut(&[u16])) {
    let mut start = 0;
    while start < units.len() {
        let (line, next) = next_line(units, start);
        visit(line);
        start = next;
    }
}

fn escape_marker_shaped_map(map: Map<String, Value>) -> Value {
    if map.len() == 1
        && let Some(key) = map.keys().next()
        && MARKER_KEYS.contains(&key.as_str())
    {
        return json!({ "$object": Value::Object(map) });
    }
    Value::Object(map)
}

fn parse_metric_fields_value(output: &Value) -> Result<Value, String> {
    let units = require_output_units(output)?;
    let mut metrics = Map::new();
    for_each_line(&units, |line| {
        let Some(separator) = line.iter().position(|&unit| unit == 61) else {
            return;
        };
        if separator == 0 {
            return;
        }
        let key_units = trim_units(&line[..separator]);
        if key_units.is_empty() {
            return;
        }
        let key = String::from_utf16_lossy(key_units);
        if key == "__proto__" {
            return;
        }
        let value = js_string_value(trim_units(&line[separator + 1..]));
        metrics.insert(key, value);
    });
    Ok(escape_marker_shaped_map(metrics))
}

fn metric(parsed: &Value, key: &str) -> Result<Option<f64>, String> {
    let value = get_prop(parsed, key)?;
    Ok(non_negative_number(&value))
}

fn parse_load_average(parsed: &Value) -> Result<Option<[f64; 3]>, String> {
    let load1 = metric(parsed, "load1")?;
    let load5 = metric(parsed, "load5")?;
    let load15 = metric(parsed, "load15")?;
    Ok(match (load1, load5, load15) {
        (Some(load1), Some(load5), Some(load15)) => Some([load1, load5, load15]),
        _ => None,
    })
}

fn parse_cpu_counters(parsed: &Value) -> Result<Option<(f64, f64)>, String> {
    let user = metric(parsed, "cpuUser")?;
    let nice = metric(parsed, "cpuNice")?;
    let system = metric(parsed, "cpuSystem")?;
    let idle = metric(parsed, "cpuIdle")?;
    let (Some(user), Some(nice), Some(system), Some(idle)) = (user, nice, system, idle) else {
        return Ok(None);
    };
    let iowait = metric(parsed, "cpuIowait")?.unwrap_or(0.0);
    let irq = metric(parsed, "cpuIrq")?.unwrap_or(0.0);
    let softirq = metric(parsed, "cpuSoftirq")?.unwrap_or(0.0);
    let steal = metric(parsed, "cpuSteal")?.unwrap_or(0.0);
    Ok(Some((
        idle + iowait,
        ((((((user + nice) + system) + idle) + iowait) + irq) + softirq) + steal,
    )))
}

fn calculate_cpu_percent(current: (f64, f64), previous: &Value) -> Result<f64, String> {
    if !js_truthy(previous) {
        return Ok(0.0);
    }
    let previous_total = js_to_number(&get_prop(previous, "total")?);
    let total_delta = current.1 - previous_total;
    let previous_idle = js_to_number(&get_prop(previous, "idle")?);
    let idle_delta = current.0 - previous_idle;
    if total_delta <= 0.0 || idle_delta < 0.0 {
        return Ok(0.0);
    }
    let ratio = ((total_delta - idle_delta) / total_delta) * 100.0;
    Ok(clamp_percent(&Value::from(ratio)))
}

fn option_number(value: Option<f64>) -> Value {
    value.map_or_else(undef, js_number_value)
}

fn normalize_resource_value(parsed: &Value, previous: &Value) -> Result<Value, String> {
    let cpu_count = math_max(1.0, math_round(metric(parsed, "cpuCount")?.unwrap_or(1.0)));
    let mem_total_kb = metric(parsed, "memTotalKb")?.unwrap_or(0.0);
    let mem_available_kb = match metric(parsed, "memAvailableKb")? {
        Some(value) if value != 0.0 => value,
        _ => match metric(parsed, "memFreeKb")? {
            Some(value) if value != 0.0 => value,
            _ => 0.0,
        },
    };
    let mem_used_kb = math_max(0.0, mem_total_kb - mem_available_kb);
    let swap_total_kb = metric(parsed, "swapTotalKb")?.unwrap_or(0.0);
    let swap_free_kb = metric(parsed, "swapFreeKb")?.unwrap_or(0.0);
    let swap_used_kb = math_max(0.0, swap_total_kb - swap_free_kb);
    let disk_blocks_kb = metric(parsed, "diskRootBlocksKb")?;
    let disk_used_kb = metric(parsed, "diskRootUsedKb")?;
    let disk_percent = metric(parsed, "diskRootPercent")?;
    let counters = parse_cpu_counters(parsed)?;
    let hostname_value = get_prop(parsed, "hostname")?;
    let hostname = match as_js_string_units(&hostname_value) {
        Some(units) => {
            let trimmed = trim_units(&units);
            let cleaned: Vec<u16> = trimmed
                .iter()
                .copied()
                .filter(|&unit| {
                    matches!(unit, 0x41..=0x5A | 0x61..=0x7A | 0x30..=0x39 | 0x2E | 0x5F | 0x2D)
                })
                .collect();
            if cleaned.is_empty() {
                undef()
            } else {
                js_string_value(&cleaned)
            }
        }
        None => undef(),
    };
    let cpu_percent = match counters {
        Some(current) => calculate_cpu_percent(current, previous)?,
        None => 0.0,
    };
    let memory_percent = if mem_total_kb > 0.0 {
        clamp_percent(&Value::from((mem_used_kb / mem_total_kb) * 100.0))
    } else {
        0.0
    };
    let swap_percent = if swap_total_kb > 0.0 {
        clamp_percent(&Value::from((swap_used_kb / swap_total_kb) * 100.0))
    } else {
        0.0
    };
    let disk_root_percent = if disk_percent.is_some() {
        let raw = get_prop(parsed, "diskRootPercent")?;
        js_number_value(clamp_percent(&raw))
    } else {
        undef()
    };

    let mut metrics = Map::new();
    metrics.insert("hostname".into(), hostname);
    metrics.insert(
        "uptimeSeconds".into(),
        option_number(metric(parsed, "uptimeSeconds")?),
    );
    metrics.insert(
        "loadAvg".into(),
        match parse_load_average(parsed)? {
            Some(values) => Value::Array(values.into_iter().map(js_number_value).collect()),
            None => undef(),
        },
    );
    metrics.insert("cpuCount".into(), js_number_value(cpu_count));
    metrics.insert("cpuPercent".into(), js_number_value(cpu_percent));
    metrics.insert("memoryPercent".into(), js_number_value(memory_percent));
    metrics.insert(
        "memoryUsedMb".into(),
        js_number_value(math_max(0.0, mem_used_kb / 1024.0)),
    );
    metrics.insert(
        "memoryTotalMb".into(),
        js_number_value(math_max(0.0, mem_total_kb / 1024.0)),
    );
    metrics.insert("swapPercent".into(), js_number_value(swap_percent));
    metrics.insert(
        "swapUsedMb".into(),
        option_number(non_negative_number(&Value::from(swap_used_kb / 1024.0))),
    );
    metrics.insert(
        "swapTotalMb".into(),
        option_number(non_negative_number(&Value::from(swap_total_kb / 1024.0))),
    );
    metrics.insert(
        "diskRootUsedMb".into(),
        match disk_used_kb {
            Some(value) => option_number(non_negative_number(&Value::from(value / 1024.0))),
            None => undef(),
        },
    );
    metrics.insert(
        "diskRootTotalMb".into(),
        match disk_blocks_kb {
            Some(value) => option_number(non_negative_number(&Value::from(value / 1024.0))),
            None => undef(),
        },
    );
    metrics.insert("diskRootPercent".into(), disk_root_percent);
    metrics.insert(
        "processCount".into(),
        option_number(metric(parsed, "processCount")?),
    );
    metrics.insert(
        "loggedInUsers".into(),
        option_number(metric(parsed, "loggedInUsers")?),
    );
    metrics.insert(
        "networkRxBytes".into(),
        option_number(metric(parsed, "networkRxBytes")?),
    );
    metrics.insert(
        "networkTxBytes".into(),
        option_number(metric(parsed, "networkTxBytes")?),
    );
    metrics.insert(
        "networkInterfaceCount".into(),
        option_number(metric(parsed, "networkInterfaceCount")?),
    );

    let counters_value = match counters {
        Some((idle, total)) => {
            let mut counters = Map::new();
            counters.insert("idle".into(), js_number_value(idle));
            counters.insert("total".into(), js_number_value(total));
            Value::Object(counters)
        }
        None => undef(),
    };
    let mut sample = Map::new();
    sample.insert("counters".into(), counters_value);
    sample.insert("metrics".into(), Value::Object(metrics));
    Ok(Value::Object(sample))
}

fn sanitize_process_text(value: &Value, fallback: &Value) -> Result<Value, String> {
    if is_undef(value) {
        return Err("TypeError: Cannot read properties of undefined (reading 'replace')".into());
    }
    if matches!(value, Value::Null) {
        return Err("TypeError: Cannot read properties of null (reading 'replace')".into());
    }
    let Some(units) = as_js_string_units(value) else {
        return Err("TypeError: value.replace is not a function".into());
    };
    let replaced: Vec<u16> = units
        .into_iter()
        .map(|unit| {
            if matches!(unit, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F) {
                0x20
            } else {
                unit
            }
        })
        .collect();
    let trimmed = trim_units(&replaced);
    if trimmed.is_empty() {
        Ok(fallback.clone())
    } else {
        Ok(js_string_value(trimmed))
    }
}

fn slice_text(value: &Value, limit: usize) -> Result<Value, String> {
    let Some(units) = as_js_string_units(value) else {
        return Err("TypeError: sanitizeProcessText(...).slice is not a function".into());
    };
    let end = units.len().min(limit);
    Ok(js_string_value(&units[..end]))
}

fn parse_process_value(fields: &Value) -> Result<Value, String> {
    let pid = match parse_integer_value(&get_prop(fields, "0")?) {
        Some(pid) if pid != 0.0 && pid >= 1.0 => pid,
        _ => return Ok(undef()),
    };
    let mut row = Map::new();
    row.insert("pid".into(), js_number_value(pid));
    row.insert(
        "ppid".into(),
        option_number(parse_integer_value(&get_prop(fields, "1")?)),
    );
    let user = sanitize_process_text(&get_prop(fields, "2")?, &js("unknown"))?;
    row.insert("user".into(), slice_text(&user, 80)?);
    let state = sanitize_process_text(&get_prop(fields, "3")?, &js("?"))?;
    row.insert("state".into(), slice_text(&state, 24)?);
    row.insert(
        "cpuPercent".into(),
        js_number_value(non_negative_number(&get_prop(fields, "4")?).unwrap_or(0.0)),
    );
    row.insert(
        "memoryPercent".into(),
        js_number_value(clamp_percent(&get_prop(fields, "5")?)),
    );
    row.insert(
        "rssKb".into(),
        option_number(non_negative_number(&get_prop(fields, "6")?)),
    );
    row.insert(
        "vszKb".into(),
        option_number(non_negative_number(&get_prop(fields, "7")?)),
    );
    let elapsed = sanitize_process_text(&get_prop(fields, "8")?, &js("-"))?;
    row.insert("elapsed".into(), slice_text(&elapsed, 32)?);
    let name = sanitize_process_text(&get_prop(fields, "9")?, &js("unknown"))?;
    row.insert("commandName".into(), slice_text(&name, 160)?);
    let command_value = get_prop(fields, "10")?;
    let name_value = get_prop(fields, "9")?;
    let fallback = if js_truthy(&name_value) {
        name_value
    } else {
        js("unknown")
    };
    let command = sanitize_process_text(&command_value, &fallback)?;
    row.insert("command".into(), slice_text(&command, 2000)?);
    Ok(Value::Object(row))
}

fn js(text: &str) -> Value {
    Value::String(text.to_string())
}

fn parse_processes_value(output: &Value, limit: &Value) -> Result<Value, String> {
    let limit_number = js_to_number(limit);
    if limit_number.is_nan() || limit_number <= 0.0 {
        return Ok(Value::Array(Vec::new()));
    }
    let units = require_output_units(output)?;
    let mut rows = Vec::new();
    let mut cursor = 0;
    while cursor < units.len() {
        let (line, next) = next_line(&units, cursor);
        cursor = next;
        if trim_units(line).is_empty() {
            continue;
        }
        let mut fields: Vec<Value> = Vec::with_capacity(11);
        let mut start = 0;
        let mut valid = true;
        for _ in 0..10 {
            let Some(length) = line[start..].iter().position(|&unit| unit == 9) else {
                valid = false;
                break;
            };
            let separator = start + length;
            fields.push(js_string_value(&line[start..separator]));
            start = separator + 1;
        }
        if !valid {
            continue;
        }
        fields.push(js_string_value(&line[start..]));
        let row = parse_process_value(&Value::Array(fields))?;
        if !is_undef(&row) {
            rows.push(row);
        }
        if rows.len() as f64 >= limit_number {
            break;
        }
    }
    Ok(Value::Array(rows))
}

pub fn parse_metric_fields(output: &Value) -> Result<Value, String> {
    parse_metric_fields_value(output)
}

pub fn normalize_resource(parsed: &Value, previous: &Value) -> Result<Value, String> {
    normalize_resource_value(parsed, previous)
}

pub fn parse_processes(output: &Value, limit: &Value) -> Result<Value, String> {
    parse_processes_value(output, limit)
}
