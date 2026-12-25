//! Results recorded from the first version of ShellX.
use serde_json::{Value, json};
use shellx_network_route::*;

fn undefined() -> Value {
    json!({ "$undefined": true })
}

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or_else(undefined);
    match name {
        "build_network_route_attempts_for_interfaces" => {
            build_network_route_attempts_for_interfaces(arg(0), arg(1)).map(Value::Array)
        }
        "describe_network_attempt" => describe_network_attempt(&arg(0)).map(Value::String),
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
