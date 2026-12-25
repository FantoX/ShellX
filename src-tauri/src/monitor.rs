//! Resource metrics, the process list and process signals of a remote server.
use crate::{
    Result, js,
    terminal::{Link, ssh},
};
use serde_json::{Value, json};
use shellx_direct_transfer::shell_quote;
use shellx_ssh_monitoring_data as data;
use std::time::Duration;

const LIMIT: usize = 4 * 1024 * 1024;
/// Sampling must not compete with somebody's work in the terminal.
const QUIET: Duration = Duration::from_secs(30);

/// Wraps a script for the login shell. A checkout with Windows line endings would
/// otherwise send carriage returns to the server.
fn login(script: &str) -> String {
    format!("sh -lc {}", shell_quote(script.replace('\r', "").trim()))
}

fn session<'a>(link: &'a Link, message: &str) -> Result<&'a ssh::Handle> {
    match link.ssh.get() {
        Some(session) if link.active() => Ok(session),
        _ => Err(message.into()),
    }
}

pub async fn metrics(id: &str, link: &Link) -> Result<Value> {
    let session = session(link, "No active SSH connection found for metrics.")?;
    if !link.quiet_for(QUIET) {
        return Err("Remote resource metrics skipped while the terminal is active.".into());
    }
    let out = ssh::exec(
        session,
        &login(include_str!("scripts/metrics.sh")),
        None,
        LIMIT,
        Duration::from_millis(4500),
        "Remote resource metrics collection timed out.",
    )
    .await?;
    let mut previous = link.cpu.lock().map_err(|_| "Terminal closed")?;
    let parsed = data::parse_metric_fields(&json!(out.stdout())).and_then(|fields| {
        data::normalize_resource(&fields, &previous.clone().unwrap_or_else(js::undefined))
    });
    let Ok(mut parsed) = parsed.map(js::plain) else {
        let reason = out.stderr();
        return Err(match reason.trim() {
            "" => "Remote resource metrics output could not be parsed.".into(),
            reason => reason.into(),
        });
    };
    if !parsed["counters"].is_null() {
        *previous = Some(parsed["counters"].take());
    }
    let mut metrics = parsed["metrics"].take();
    metrics["connectionId"] = json!(id);
    metrics["sampledAt"] = json!(js::now());
    Ok(metrics)
}

pub async fn processes(p: &Value, link: &Link) -> Result<Value> {
    let session = session(
        link,
        "Process monitoring requires an active SSH connection.",
    )?;
    let limit = match &p["limit"] {
        Value::Null => 120,
        value => value
            .as_u64()
            .filter(|n| (10..=300).contains(n))
            .ok_or("Invalid process limit")?,
    };
    let sort = match p["sortBy"].as_str() {
        None | Some("cpu") => "cpu",
        Some("memory") => "memory",
        Some(_) => return Err("Invalid process order".into()),
    };
    let script = include_str!("scripts/processes.sh")
        .replace("__LIMIT__", &limit.to_string())
        .replace("__SORT__", if sort == "cpu" { "-pcpu" } else { "-pmem" });
    let out = ssh::exec(
        session,
        &login(&script),
        None,
        LIMIT,
        Duration::from_secs(8),
        "Remote process sampling timed out.",
    )
    .await?;
    if !out.success() && out.stdout().trim().is_empty() {
        return Err(match out.stderr().trim() {
            "" => "Remote process list command failed.".into(),
            reason => reason.into(),
        });
    }
    let processes = data::parse_processes(&json!(out.stdout()), &json!(limit))?;
    Ok(
        json!({"connectionId": p["connectionId"], "sampledAt": js::now(), "sortBy": sort,
        "processes": js::plain(processes)}),
    )
}

pub async fn kill(p: &Value, link: &Link) -> Result<Value> {
    let session = session(link, "Process control requires an active SSH connection.")?;
    let pid = p["pid"]
        .as_u64()
        .filter(|pid| (2..=4_194_304).contains(pid))
        .ok_or("ShellX refuses to signal PID 1 or invalid system PIDs.")?;
    let signal = match p["signal"].as_str() {
        None | Some("TERM") => "TERM",
        Some("KILL") => "KILL",
        Some(_) => return Err("Invalid process signal".into()),
    };
    let script = include_str!("scripts/kill.sh")
        .replace("__PID__", &pid.to_string())
        .replace("__SIGNAL__", signal);
    let out = ssh::exec(
        session,
        &login(&script),
        None,
        LIMIT,
        Duration::from_secs(5),
        "Timed out while sending the process signal.",
    )
    .await?;
    let text = if out.stdout.is_empty() {
        out.stderr()
    } else {
        out.stdout()
    };
    let message = match text.trim() {
        "" => format!("Signal {signal} sent to PID {pid}."),
        text => text.into(),
    };
    if !out.success() {
        return Err(message.into());
    }
    Ok(json!({"connectionId": p["connectionId"], "pid": pid, "signal": signal, "message": message}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_scripts_have_no_carriage_returns() {
        assert_eq!(login("a\r\nb'c\r\n"), "sh -lc 'a\nb'\\''c'");
        assert!(!include_str!("scripts/metrics.sh").contains('\''));
    }
}
