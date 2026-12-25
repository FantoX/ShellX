//! Results recorded from the first version of ShellX.
use serde_json::{Value, json};
use shellx_ai_provider::*;

fn undefined() -> Value {
    json!({ "$undefined": true })
}

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or_else(undefined);
    match name {
        "build_system_prompt" => build_system_prompt(&arg(0)),
        "with_terminal_context" => with_terminal_context(&arg(0), &arg(1)),
        "build_provider_payload" => {
            build_provider_payload(&arg(0), &arg(1), &arg(2), &arg(3), &arg(4), &arg(5))
        }
        "parse_stream_line" => parse_stream_line(&arg(0), &arg(1)),
        "get_path" => get_path(&arg(0), &arg(1)),
        "trim_trailing_slash" => trim_trailing_slash(&arg(0)),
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
