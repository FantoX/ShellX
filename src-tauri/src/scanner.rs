//! Read-only security evidence from the connected servers.
use crate::{Result, js, terminal::ssh};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use shellx_security_collector as collector;
use shellx_security_parser::parse_security_collector_output;
use shellx_security_scanner_helpers as helpers;
use shellx_security_snapshot::build_security_scan_snapshot_values;
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};

const CONCURRENCY: usize = 3;
const LIMIT: usize = 16 * 1024 * 1024;

pub struct Target {
    pub connection: String,
    pub profile: Value,
    pub session: Arc<ssh::Handle>,
}
pub struct Options {
    mode: &'static str,
    udp: bool,
}

pub fn options(p: &Value) -> Result<Options> {
    let mode = match p["mode"].as_str() {
        Some("quick") => "quick",
        Some("deep") => "deep",
        Some("standard") => "standard",
        None if p["mode"].is_null() => "standard",
        _ => return Err("Invalid scan mode".into()),
    };
    let udp = match &p["includeUdp"] {
        // The page's schema fills in `true` before the service sees the request.
        Value::Null => mode != "quick",
        value => value.as_bool().ok_or("Invalid UDP option")?,
    };
    Ok(Options { mode, udp })
}

pub fn connections(p: &Value) -> Result<Vec<&str>> {
    let ids = p["connectionIds"]
        .as_array()
        .filter(|ids| (1..=64).contains(&ids.len()))
        .ok_or("Choose between 1 and 64 connected servers")?;
    let mut seen = HashSet::new();
    let mut unique = vec![];
    for id in ids {
        let id = id
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("Invalid connection")?;
        if seen.insert(id) {
            unique.push(id);
        }
    }
    Ok(unique)
}

pub async fn scan(targets: Vec<Target>, warnings: Vec<String>, options: &Options) -> Result<Value> {
    let started = Instant::now();
    let mut seen = HashSet::new();
    let targets: Vec<Target> = targets
        .into_iter()
        .filter(|t| seen.insert(t.profile["id"].to_string()))
        .collect();
    let evidence: Vec<Value> = stream::iter(targets)
        .map(|target| async move { scan_target(&target, options).await })
        .buffered(CONCURRENCY)
        .collect()
        .await;
    let snapshot = build_security_scan_snapshot_values(&[
        json!(uuid::Uuid::new_v4().to_string()),
        json!(js::now()),
        json!(started.elapsed().as_millis() as u64),
        json!(options.mode),
        Value::Array(evidence),
        json!(warnings),
        json!(js::millis()),
        json!(js::timezone_offset_minutes()),
    ])
    .map_err(js::error)?;
    let mut snapshot = js::plain(snapshot);
    snapshot["includeUdp"] = json!(options.udp);
    Ok(snapshot)
}

async fn scan_target(target: &Target, options: &Options) -> Value {
    let started = Instant::now();
    let p = &target.profile;
    let mut item = json!({"id": p["id"], "connectionId": target.connection, "sessionId": p["id"],
        "sessionName": p["name"], "host": p["host"], "username": p["username"],
        "environment": p["environment"]});
    let result = async {
        let out = collect(target, options).await?;
        let evidence = parse_security_collector_output(
            &json!(out.stdout()),
            &json!(options.udp),
            &js::undefined(),
            &js::undefined(),
        )
        .map_err(js::error)?;
        let mut warnings = helpers::normalize_warnings(&json!(out.stderr())).map_err(js::error)?;
        if let (Some(code @ 1..), Some(list)) = (out.code, warnings.as_array_mut()) {
            list.push(json!(format!(
                "The collector ended early with exit code {code}."
            )));
        }
        Result::Ok((evidence, warnings))
    }
    .await;
    match result {
        Ok((evidence, warnings)) => {
            let clean = |list: &Value| list.as_array().is_none_or(Vec::is_empty);
            item["sshPort"] = p["port"].clone();
            item["status"] = json!(if clean(&warnings) && clean(&evidence["warnings"]) {
                "ready"
            } else {
                "partial"
            });
            item["evidence"] = evidence;
            item["warnings"] = warnings;
        }
        Err(e) => {
            item["status"] = json!("error");
            item["warnings"] = json!([e.to_string()]);
        }
    }
    item["durationMs"] = json!(started.elapsed().as_millis() as u64);
    item
}

async fn collect(target: &Target, options: &Options) -> Result<ssh::Output> {
    let timeout = Duration::from_secs(match options.mode {
        "quick" => 20,
        "deep" => 75,
        _ => 45,
    });
    let input = |shell: Value| json!({"mode": options.mode, "includeUdp": options.udp, "targetHost": target.profile["host"], "shell": shell});
    let commands = [
        collector::build_unix_security_collector_command(&input(js::undefined())),
        collector::build_windows_security_collector_command(&input(js::undefined())),
        collector::build_windows_security_collector_command(&input(json!("pwsh"))),
    ];
    let mut reasons = vec![];
    for command in commands {
        let out = ssh::exec(
            &target.session,
            &command.map_err(js::error)?,
            None,
            LIMIT,
            timeout,
            "Remote command timed out.",
        )
        .await?;
        if helpers::has_security_collector_output(&json!(out.stdout())).map_err(js::error)? == true
        {
            return Ok(out);
        }
        if !out.stderr.is_empty() {
            reasons.push(out.stderr());
        }
    }
    let reason = reasons.join("\n");
    Err(match reason.trim() {
        "" => "No compatible ShellX security collector could run on this SSH server.".into(),
        reason => reason.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_rules_match_the_schema() {
        assert_eq!(
            connections(&json!({"connectionIds":["a","b","a"]})).unwrap(),
            ["a", "b"]
        );
        for bad in [json!([]), json!([1]), json!([""]), json!(vec!["x"; 65])] {
            assert!(connections(&json!({ "connectionIds": bad })).is_err());
        }
        let quick = options(&json!({"mode":"quick"})).unwrap();
        assert_eq!((quick.mode, quick.udp), ("quick", false));
        assert!(options(&json!({})).unwrap().udp);
        assert!(options(&json!({"mode":"other"})).is_err());
    }

    #[tokio::test]
    async fn empty_scan_still_reports_warnings() {
        let options = options(&json!({"mode":"quick"})).unwrap();
        let snapshot = scan(vec![], vec!["One tab closed.".into()], &options)
            .await
            .unwrap();
        assert_eq!(snapshot["includeUdp"], false);
        assert_eq!(snapshot["mode"], "quick");
        assert!(snapshot.to_string().contains("One tab closed."));
        assert!(!snapshot.to_string().contains("$undefined"));
    }
}
