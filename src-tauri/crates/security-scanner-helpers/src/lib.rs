use serde_json::{Map, Number, Value};

const SECURITY_SECTION_MARKER: &str = "__SHELLX_SECURITY_SECTION__:";

fn object_marker<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(object) if object.len() == 1 => object.get(key),
        _ => None,
    }
}

fn is_undefined(value: &Value) -> bool {
    object_marker(value, "$undefined").and_then(Value::as_bool) == Some(true)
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

fn ascii_units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn contains_units(haystack: &[u16], needle: &[u16]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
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

fn trim_js_units(units: &[u16]) -> &[u16] {
    let Some(start) = units.iter().position(|&unit| !is_js_space_unit(unit)) else {
        return &[];
    };
    let end = units
        .iter()
        .rposition(|&unit| !is_js_space_unit(unit))
        .map_or(start, |index| index + 1);
    &units[start..end]
}

fn is_control_unit(unit: u16) -> bool {
    unit <= 0x001f || unit == 0x007f
}

fn string_units(value: &Value, variable: &str, method: &str) -> Result<Vec<u16>, String> {
    if let Some(units) = as_js_string_units(value) {
        return Ok(units);
    }
    if is_undefined(value) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{method}')"
        ));
    }
    if matches!(value, Value::Null) {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{method}')"
        ));
    }
    Err(format!("TypeError: {variable}.{method} is not a function"))
}

pub fn has_security_collector_output(stdout: &Value) -> Result<Value, String> {
    let units = string_units(stdout, "stdout", "includes")?;
    Ok(Value::Bool(contains_units(
        &units,
        &ascii_units(SECURITY_SECTION_MARKER),
    )))
}

fn split_warning_lines(units: &[u16]) -> Vec<&[u16]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (index, &unit) in units.iter().enumerate() {
        if unit == 0x000A {
            let mut end = index;
            if end > start && units[end - 1] == 0x000D {
                end -= 1;
            }
            lines.push(&units[start..end]);
            start = index + 1;
        }
    }
    lines.push(&units[start..]);
    lines
}

pub fn normalize_warnings(stderr: &Value) -> Result<Value, String> {
    let units = string_units(stderr, "stderr", "split")?;
    let mut warnings: Vec<Value> = Vec::new();
    for line in split_warning_lines(&units) {
        let cleaned: Vec<u16> = line
            .iter()
            .copied()
            .filter(|&unit| !is_control_unit(unit))
            .collect();
        let trimmed = trim_js_units(&cleaned);
        if trimmed.is_empty() {
            continue;
        }
        let sliced = &trimmed[..trimmed.len().min(600)];
        warnings.push(js_string_value(sliced));
        if warnings.len() == 10 {
            break;
        }
    }
    Ok(Value::Array(warnings))
}

pub fn shell_quote(value: &Value) -> Result<Value, String> {
    let units = string_units(value, "value", "replace")?;
    let mut out = Vec::with_capacity(units.len() + 2);
    out.push(u16::from(b'\''));
    for &unit in &units {
        if unit == u16::from(b'\'') {
            out.extend_from_slice(&[
                u16::from(b'\''),
                u16::from(b'\\'),
                u16::from(b'\''),
                u16::from(b'\''),
            ]);
        } else {
            out.push(unit);
        }
    }
    out.push(u16::from(b'\''));
    Ok(js_string_value(&out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn units_of(code_units: &[u16]) -> Value {
        json!({ "$utf16": code_units })
    }

    fn undef() -> Value {
        json!({ "$undefined": true })
    }

    fn utf16_of(value: &Value) -> Vec<u16> {
        object_marker(value, "$utf16")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_u64().and_then(|unit| u16::try_from(unit).ok()))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn matches_scanner_helper_edge_behavior() {
        let present = json!("__SHELLX_SECURITY_SECTION__:identity");
        assert_eq!(has_security_collector_output(&present), Ok(json!(true)));
        assert_eq!(
            has_security_collector_output(&json!("__SHELLX_SECURITY_SECTION__")),
            Ok(json!(false))
        );
        assert_eq!(
            has_security_collector_output(&json!("__SHELLX_SECURITY_STATUS__:available")),
            Ok(json!(false))
        );
        assert_eq!(
            has_security_collector_output(&undef()),
            Err("TypeError: Cannot read properties of undefined (reading 'includes')".into())
        );
        let warnings = |value: Value| normalize_warnings(&value).unwrap_or(json!(null));
        assert_eq!(warnings(json!("")), json!([]));
        assert_eq!(
            warnings(json!("one\r\ntwo\nthree\rfour")),
            json!(["one", "two", "threefour"])
        );
        assert_eq!(warnings(json!("a\r\r\nb")), json!(["a", "b"]));
        assert_eq!(warnings(json!("a\n\rb")), json!(["a", "b"]));
        assert_eq!(warnings(json!("\u{0}a\u{1f}b\u{7f}c")), json!(["abc"]));
        assert_eq!(
            warnings(json!("\u{a0}\u{feff}trim\u{3000}")),
            json!(["trim"])
        );
        assert_eq!(warnings(json!("\u{85}x\u{85}")), json!(["\u{85}x\u{85}"]));
        assert_eq!(warnings(json!("   \n\t\n")), json!([]));
        let fifteen = (1..=15)
            .map(|i| format!("line{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            warnings(Value::String(fifteen)),
            json!([
                "line1", "line2", "line3", "line4", "line5", "line6", "line7", "line8", "line9",
                "line10"
            ])
        );
        let long = "a".repeat(601);
        assert_eq!(warnings(Value::String(long)), json!(["a".repeat(600)]));
        let mut straddle = "a".repeat(599);
        straddle.push('😀');
        straddle.push('b');
        let cut = warnings(Value::String(straddle));
        let expected_units: Vec<u16> = "a".repeat(599).encode_utf16().chain([0xd83d]).collect();
        assert_eq!(utf16_of(&cut[0]), expected_units);

        let quoted = shell_quote(&json!("a'b")).unwrap_or(json!(null));
        assert_eq!(quoted, json!("'a'\\''b'"));
        assert_eq!(shell_quote(&json!("")), Ok(json!("''")));
        let lone = shell_quote(&units_of(&[0x61, 0x27, 0xd800])).unwrap_or(json!(null));
        assert_eq!(
            utf16_of(&lone),
            vec![0x27, 0x61, 0x27, 0x5c, 0x27, 0x27, 0xd800, 0x27]
        );
    }
}
