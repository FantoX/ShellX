//! Conversions for the shared crates, which exchange JavaScript values as JSON.
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn undefined() -> Value {
    json!({ "$undefined": true })
}

fn marker(value: &Value) -> Option<(&str, &Value)> {
    let object = value.as_object().filter(|o| o.len() == 1)?;
    object.iter().next().map(|(k, v)| (k.as_str(), v))
}

/// Turns crate output into ordinary JSON: undefined properties disappear, as they
/// do in JSON.
pub fn plain(value: Value) -> Value {
    match marker(&value) {
        Some(("$undefined", _)) => return Value::Null,
        Some(("$utf16", Value::Array(units))) => {
            let units: Vec<u16> = units
                .iter()
                .filter_map(|u| u.as_u64().and_then(|u| u.try_into().ok()))
                .collect();
            return json!(String::from_utf16_lossy(&units));
        }
        Some(("$num", Value::String(text))) => {
            return if text == "-0" { json!(0) } else { Value::Null };
        }
        Some(("$object", inner @ Value::Object(_))) => return entries(inner.clone()),
        _ => (),
    }
    match value {
        Value::Array(items) => items.into_iter().map(plain).collect(),
        other => entries(other),
    }
}

fn entries(value: Value) -> Value {
    match value {
        Value::Object(map) => map
            .into_iter()
            .filter(|(_, v)| !matches!(marker(v), Some(("$undefined", _))))
            .map(|(k, v)| (k, plain(v)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        other => other,
    }
}

/// Drops the JavaScript error name that the shared crates put before a message.
pub fn error(message: String) -> crate::Error {
    match message.split_once("Error: ") {
        Some(("" | "Type" | "Range" | "Syntax" | "Reference" | "URI" | "Eval", rest)) => {
            rest.into()
        }
        _ => message.into(),
    }
}

/// Like JavaScript's `getTimezoneOffset`: positive west of Greenwich.
pub fn timezone_offset_minutes() -> i32 {
    time::UtcOffset::current_local_offset().map_or(0, |o| -i32::from(o.whole_minutes()))
}

pub fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The current time as JavaScript's `toISOString` writes it.
pub fn now() -> String {
    iso(millis())
}

fn iso(millis: u64) -> String {
    let (days, ms) = ((millis / 86_400_000) as i64, millis % 86_400_000);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_drops_undefined_and_decodes_markers() {
        let value = json!({"a": undefined(), "b": [undefined(), 1], "c": {"$utf16": [97, 0xd800]},
            "d": {"$object": {"$undefined": true}}, "e": {"$num": "NaN"}});
        assert_eq!(
            plain(value),
            json!({"b": [null, 1], "c": "a\u{fffd}", "d": {"$undefined": true}, "e": null})
        );
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(iso(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
    }
}
