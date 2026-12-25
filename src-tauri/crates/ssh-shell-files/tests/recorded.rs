//! Results recorded from the first version of ShellX.
use serde_json::{Value, json};
use shellx_ssh_shell_files::*;

fn undefined() -> Value {
    json!({ "$undefined": true })
}

fn call(name: &str, args: &[Value]) -> Result<Value, String> {
    let arg = |index: usize| args.get(index).cloned().unwrap_or_else(undefined);
    let text = |index: usize| {
        arg(index)
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("TypeError: argument {index} must be a string"))
    };
    match name {
        "build_shell_prelude" => Ok(Value::String(build_shell_prelude())),
        "build_readdir_script" => Ok(Value::String(build_readdir_script())),
        "build_lstat_script" => Ok(Value::String(build_lstat_script())),
        "encode_path" => Ok(Value::String(encode_path(&text(0)?)?)),
        "parse_attributes_data" => parse_attributes_data(&text(0)?),
        "parse_directory_listing_data" => {
            Ok(Value::Array(parse_directory_listing_data(&text(0)?)?))
        }
        "normalize_chmod_mode" => Ok(Value::String(normalize_chmod_mode(&arg(0))?)),
        "parse_realpath_output" => Ok(Value::String(parse_realpath_output(&text(0)?)?)),
        _ => panic!("No function {name}"),
    }
}

/// 1 and 1.0 are the same number.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => left.as_f64() == right.as_f64(),
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same(left, right))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .all(|(key, value)| right.get(key).is_some_and(|other| same(value, other)))
        }
        _ => left == right,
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
            None => assert!(same(&result.unwrap(), &case["ok"]), "{line}"),
        }
    }
}
