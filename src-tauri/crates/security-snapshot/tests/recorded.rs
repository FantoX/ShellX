//! Results recorded from the first version of ShellX.
use serde_json::Value;
use shellx_security_snapshot::*;

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    match name {
        "build_security_scan_snapshot_values" => build_security_scan_snapshot_values(args),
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
