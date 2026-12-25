//! Results recorded from the first version of ShellX.
use serde_json::{Value, json};
use shellx_security_collector::*;

fn undefined() -> Value {
    json!({ "$undefined": true })
}

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or_else(undefined);
    match name {
        "build_unix_security_collector_command" => Ok(Value::String(
            build_unix_security_collector_command(&arg(0))?,
        )),
        "build_windows_security_collector_command" => Ok(Value::String(
            build_windows_security_collector_command(&arg(0))?,
        )),
        _ => panic!("No function {name}"),
    }
}

#[test]
fn recorded_results() {
    for line in include_str!("recorded.jsonl").lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let result = call(
            case["fn"].as_str().unwrap(),
            case["args"].as_array().unwrap(),
        );
        match case.get("error") {
            Some(error) => assert_eq!(result.unwrap_err(), error.as_str().unwrap(), "{line}"),
            None => assert_eq!(result.unwrap(), case["ok"], "{line}"),
        }
    }
}
