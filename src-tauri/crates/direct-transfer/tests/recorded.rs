//! Results recorded from the first version of ShellX.
use serde_json::{Value, json};
use shellx_direct_transfer::*;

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
        "shell_quote" => Ok(Value::String(shell_quote(&text(0)?))),
        "build_direct_host_candidates" => Ok(Value::Array(
            build_direct_host_candidates(&arg(0), &arg(1))?
                .into_iter()
                .map(Value::String)
                .collect(),
        )),
        "build_direct_host_discovery_command" => Ok(Value::String(
            build_direct_host_discovery_command().to_string(),
        )),
        "create_direct_transfer_marker" => {
            Ok(Value::String(create_direct_transfer_marker(&text(0)?)))
        }
        "build_direct_workspace_command" => {
            Ok(Value::String(build_direct_workspace_command(&text(0)?)))
        }
        "parse_direct_workspace_output" => parse_direct_workspace_output(&text(0)?),
        "build_restricted_authorization" => Ok(Value::String(build_restricted_authorization(
            &text(0)?,
            &text(1)?,
            &text(2)?,
        )?)),
        "build_install_authorization_command" => Ok(Value::String(
            build_install_authorization_command(&text(0)?, &text(1)?),
        )),
        "build_remove_authorization_command" => {
            Ok(Value::String(build_remove_authorization_command(&text(0)?)))
        }
        "build_cleanup_workspace_command" => {
            Ok(Value::String(build_cleanup_workspace_command(&text(0)?)?))
        }
        "build_direct_transfer_command" => {
            let identity = arg(4).as_str().map(str::to_string);
            Ok(Value::String(build_direct_transfer_command(
                &arg(0),
                &arg(1),
                &text(2)?,
                &text(3)?,
                identity.as_deref(),
            )?))
        }
        "build_direct_destination_command" => Ok(Value::String(build_direct_destination_command(
            &text(0)?,
            &text(1)?,
        )?)),
        "describe_direct_transfer_failure" => Ok(Value::String(describe_direct_transfer_failure(
            args.first(),
        )?)),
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
