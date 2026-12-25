mod templates;

use serde_json::{Value, json};
use templates::{UNIX_TEMPLATE, WINDOWS_TEMPLATE};

const SSH_POLICY_KEYS: &str = "permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication|protocol|x11forwarding|maxauthtries|port|listenaddress";

const ACTIVE_SCAN_PORTS_QUICK: &[u32] = &[
    21, 22, 23, 25, 53, 80, 111, 135, 139, 443, 445, 1433, 2049, 2375, 3306, 3389, 5432, 5985,
    6379, 8080,
];

const ACTIVE_SCAN_PORTS_STANDARD: &[u32] = &[
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 500, 514, 587,
    636, 873, 993, 995, 1025, 1433, 1521, 2049, 2375, 2379, 2380, 3000, 3306, 3389, 5000, 5432,
    5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001, 7002, 8000, 8080, 8081, 8443, 8888, 9000, 9092,
    9200, 9300, 9418, 10000, 10250, 10255, 11211, 15672, 27017, 28017,
];

const ACTIVE_SCAN_PORTS_DEEP: &[u32] = &[
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143,
    161, 389, 443, 445, 465, 500, 514, 515, 548, 587, 623, 636, 873, 902, 993, 995, 1025, 1080,
    1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 2380, 2483, 2484, 3000, 3128,
    3260, 3306, 3389, 3690, 4369, 5000, 5044, 5060, 5222, 5432, 5601, 5672, 5900, 5984, 5985, 5986,
    6000, 6379, 6443, 7001, 7002, 7199, 8000, 8008, 8080, 8081, 8086, 8200, 8443, 8500, 8529, 8888,
    9000, 9042, 9092, 9100, 9200, 9300, 9418, 9443, 10000, 10250, 10255, 11211, 15672, 27017,
    27018, 28017, 50070,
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
    object_marker(value, "$undefined").and_then(Value::as_bool) == Some(true)
}

fn is_nullish(value: &Value) -> bool {
    matches!(value, Value::Null) || is_undef(value)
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

fn truthy(value: &Value) -> bool {
    if is_undef(value) {
        return false;
    }
    if let Some(units) = as_js_string_units(value) {
        return !units.is_empty();
    }
    if let Some(number) = js_number(value) {
        return number != 0.0 && !number.is_nan();
    }
    if let Some(bigint) = object_marker(value, "$bigint").and_then(Value::as_str) {
        return bigint != "0";
    }
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) | Value::Array(_) | Value::Object(_) => true,
        Value::String(text) => !text.is_empty(),
        Value::Number(_) => false,
    }
}

fn get_prop(value: &Value, key: &str) -> Result<Value, String> {
    if is_undef(value) {
        return Ok(undef());
    }
    match value {
        Value::Null => Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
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

fn normalize_mode(mode: &Value) -> &'static str {
    if let Some(units) = as_js_string_units(mode) {
        if units == "quick".encode_utf16().collect::<Vec<u16>>() {
            return "quick";
        }
        if units == "deep".encode_utf16().collect::<Vec<u16>>() {
            return "deep";
        }
    }
    "standard"
}

fn is_js_space_unit(unit: u16) -> bool {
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
            | 0xFEFF
    )
}

fn normalize_scan_host(host: &Value) -> Result<String, String> {
    let units = if is_nullish(host) {
        Vec::new()
    } else if let Some(units) = as_js_string_units(host) {
        units
    } else {
        return Err("TypeError: (host ?? \"\").trim is not a function".into());
    };
    let Some(start) = units.iter().position(|&unit| !is_js_space_unit(unit)) else {
        return Ok(String::new());
    };
    let end = units
        .iter()
        .rposition(|&unit| !is_js_space_unit(unit))
        .map_or(start, |index| index + 1);
    let trimmed = &units[start..end];
    if trimmed.len() > 255 {
        return Ok(String::new());
    }
    let mut out = String::with_capacity(trimmed.len());
    for &unit in trimmed {
        let allowed = u8::try_from(unit).is_ok_and(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-')
        });
        if !allowed {
            return Ok(String::new());
        }
        out.push(char::from(unit as u8));
    }
    Ok(out)
}

pub fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for character in value.chars() {
        if character == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(character);
        }
    }
    out.push('\'');
    out
}

fn normalize_powershell_single_quoted_string(value: &str) -> String {
    value.replace('\'', "''")
}

fn active_ports_for_mode(mode: &str) -> &'static [u32] {
    match mode {
        "quick" => ACTIVE_SCAN_PORTS_QUICK,
        "deep" => ACTIVE_SCAN_PORTS_DEEP,
        _ => ACTIVE_SCAN_PORTS_STANDARD,
    }
}

fn join_ports(ports: &[u32], separator: char) -> String {
    let mut out = String::new();
    for (index, port) in ports.iter().enumerate() {
        if index > 0 {
            out.push(separator);
        }
        out.push_str(&port.to_string());
    }
    out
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

fn js_to_string(value: &Value) -> String {
    if is_undef(value) {
        return "undefined".into();
    }
    if let Some(units) = as_js_string_units(value) {
        return String::from_utf16_lossy(&units);
    }
    if let Some(number) = js_number(value) {
        return js_number_to_string(number);
    }
    if let Some(bigint) = object_marker(value, "$bigint").and_then(Value::as_str) {
        return bigint.to_string();
    }
    match value {
        Value::Null => "null".into(),
        Value::Bool(true) => "true".into(),
        Value::Bool(false) => "false".into(),
        Value::Array(items) => {
            let mut out = String::new();
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                if !matches!(item, Value::Null) && !is_undef(item) {
                    out.push_str(&js_to_string(item));
                }
            }
            out
        }
        _ => "[object Object]".into(),
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode_utf16le(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len().saturating_mul(2));
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let combined = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(
            BASE64_ALPHABET[((combined >> 18) & 63) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((combined >> 12) & 63) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(BASE64_ALPHABET[((combined >> 6) & 63) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(combined & 63) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

pub fn build_unix_security_collector_command(options: &Value) -> Result<String, String> {
    let mode = normalize_mode(&get_prop(options, "mode")?);
    let include_udp_value = get_prop(options, "includeUdp")?;
    let include_udp = if is_nullish(&include_udp_value) {
        mode != "quick"
    } else {
        truthy(&include_udp_value)
    };
    let active_ports = join_ports(active_ports_for_mode(mode), ' ');
    let target_host = normalize_scan_host(&get_prop(options, "targetHost")?)?;
    let script = UNIX_TEMPLATE
        .replace("@@SX_MODE_QUOTED@@", &shell_quote(mode))
        .replace("@@SX_INCLUDE_UDP@@", if include_udp { "1" } else { "0" })
        .replace("@@SX_ACTIVE_PORTS_QUOTED@@", &shell_quote(&active_ports))
        .replace("@@SX_TARGET_HOST_QUOTED@@", &shell_quote(&target_host))
        .replace("@@SX_POLICY_KEYS@@", SSH_POLICY_KEYS);
    Ok(format!("sh -lc {}", shell_quote(&script)))
}

pub fn build_windows_security_collector_command(options: &Value) -> Result<String, String> {
    let mode = normalize_mode(&get_prop(options, "mode")?);
    let include_udp_value = get_prop(options, "includeUdp")?;
    let include_udp = if is_nullish(&include_udp_value) {
        mode != "quick"
    } else {
        truthy(&include_udp_value)
    };
    let active_ports = join_ports(active_ports_for_mode(mode), ',');
    let target_host = normalize_powershell_single_quoted_string(&normalize_scan_host(&get_prop(
        options,
        "targetHost",
    )?)?);
    let script = WINDOWS_TEMPLATE
        .replace("@@SX_MODE@@", mode)
        .replace(
            "@@SX_INCLUDE_UDP@@",
            if include_udp { "$true" } else { "$false" },
        )
        .replace("@@SX_ACTIVE_PORTS@@", &active_ports)
        .replace("@@SX_TARGET_HOST@@", &target_host)
        .replace("@@SX_POLICY_KEYS@@", SSH_POLICY_KEYS);
    let encoded = base64_encode_utf16le(&script);
    let shell_value = get_prop(options, "shell")?;
    let shell = if is_nullish(&shell_value) {
        "powershell.exe".to_string()
    } else {
        js_to_string(&shell_value)
    };
    Ok(format!(
        "{shell} -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(value: &str) -> String {
        normalize_scan_host(&Value::String(value.into())).unwrap_or_else(|error| error)
    }

    #[test]
    fn validates_hosts_modes_and_quotes() {
        assert_eq!(host("  prod.db-01.example.com  "), "prod.db-01.example.com");
        assert_eq!(host("2001:db8::1"), "2001:db8::1");
        assert_eq!(host("host_with_underscore"), "host_with_underscore");
        assert_eq!(host(""), "");
        assert_eq!(host("   "), "");
        assert_eq!(host("bad host"), "");
        assert_eq!(host("host/path"), "");
        assert_eq!(host(&"a".repeat(255)), "a".repeat(255));
        assert_eq!(host(&"a".repeat(256)), "");
        assert_eq!(host("üñï.example"), "");
        assert_eq!(normalize_scan_host(&undef()).unwrap_or_default(), "");
        assert_eq!(normalize_scan_host(&Value::Null).unwrap_or_default(), "");
        assert_eq!(normalize_mode(&json!("quick")), "quick");
        assert_eq!(normalize_mode(&json!("deep")), "deep");
        assert_eq!(normalize_mode(&json!("standard")), "standard");
        assert_eq!(normalize_mode(&json!("QUICK")), "standard");
        assert_eq!(normalize_mode(&undef()), "standard");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(normalize_powershell_single_quoted_string("a'b"), "a''b");
    }

    #[test]
    fn builds_collector_commands_and_errors() {
        let unix = build_unix_security_collector_command(&json!({})).unwrap_or_default();
        assert!(unix.starts_with("sh -lc 'set +e\nexport LC_ALL=C\nsx_mode='"));
        assert!(unix.contains("sx_include_udp=1\n"));
        assert!(unix.contains("sx_target_host='\\'''\\''\n"));
        assert!(unix.contains("if [ \"$sx_include_udp\" = \"1\" ]"));
        let quick = build_unix_security_collector_command(&json!({
            "mode": "quick",
            "includeUdp": false,
            "targetHost": "192.168.1.20"
        }))
        .unwrap_or_default();
        assert!(quick.contains("sx_mode='\\''quick'\\''"));
        assert!(quick.contains("sx_include_udp=0\n"));
        assert!(quick.contains("sx_target_host='\\''192.168.1.20'\\''"));
        assert!(quick.contains("21 22 23 25 53 80 111 135 139 443 445 1433 2049 2375 3306 3389 5432 5985 6379 8080'\\''"));

        let windows = build_windows_security_collector_command(&json!({
            "mode": "deep",
            "includeUdp": true,
            "targetHost": "2001:db8::1"
        }))
        .unwrap_or_default();
        assert!(windows.starts_with(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
        ));
        assert!(windows.len() > 10000);
        let custom =
            build_windows_security_collector_command(&json!({"shell": "pwsh"})).unwrap_or_default();
        assert!(custom.starts_with(
            "pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
        ));
        let empty =
            build_windows_security_collector_command(&json!({"shell": ""})).unwrap_or_default();
        assert!(
            empty.starts_with(
                " -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
            )
        );

        assert_eq!(
            build_unix_security_collector_command(&Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'mode')".into())
        );
        assert_eq!(
            build_windows_security_collector_command(&Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'mode')".into())
        );
        assert_eq!(base64_encode_utf16le("hi"), "aABpAA==");
    }
}
