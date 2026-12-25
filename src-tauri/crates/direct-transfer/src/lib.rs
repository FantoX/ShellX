use regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

const V4: &str = "(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])";

static IPV4_REGEX: LazyLock<Result<Regex, String>> = LazyLock::new(|| {
    Regex::new(r"\A(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\z")
        .map_err(|e| e.to_string())
});

static IPV6_REGEX: LazyLock<Result<Regex, String>> = LazyLock::new(|| {
    const SEG: &str = "(?:[0-9a-fA-F]{1,4})";
    let pattern = format!(
        r"\A(?:(?:{SEG}:){{7}}(?:{SEG}|:)|(?:{SEG}:){{6}}(?:{V4}|:{SEG}|:)|(?:{SEG}:){{5}}(?::{V4}|(?::{SEG}){{1,2}}|:)|(?:{SEG}:){{4}}(?:(?::{SEG}){{0,1}}:{V4}|(?::{SEG}){{1,3}}|:)|(?:{SEG}:){{3}}(?:(?::{SEG}){{0,2}}:{V4}|(?::{SEG}){{1,4}}|:)|(?:{SEG}:){{2}}(?:(?::{SEG}){{0,3}}:{V4}|(?::{SEG}){{1,5}}|:)|(?:{SEG}:){{1}}(?:(?::{SEG}){{0,4}}:{V4}|(?::{SEG}){{1,6}}|:)|(?::(?:(?::{SEG}){{0,5}}:{V4}|(?::{SEG}){{1,7}}|:)))(?:%[0-9a-zA-Z.:-]{{1,}})?\z"
    );
    Regex::new(&pattern).map_err(|e| e.to_string())
});

static PUBLIC_KEY_REGEX: LazyLock<Result<Regex, String>> = LazyLock::new(|| {
    Regex::new(r"\Assh-ed25519 [A-Za-z0-9+/=]+(?:[\x09-\x0d\x20\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+[^\x09-\x0d\x20\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}][^\n\r\u{2028}\u{2029}]*)?\z")
        .map_err(|e| e.to_string())
});

static DECIMAL_REGEX: LazyLock<Result<Regex, String>> = LazyLock::new(|| {
    Regex::new(r"\A[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z")
        .map_err(|e| e.to_string())
});

fn is_ws(c: char) -> bool {
    matches!(c, '\u{9}'..='\u{d}' | '\u{20}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn trim_js(s: &str) -> &str {
    s.trim_matches(is_ws)
}

fn split_ws(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        if is_ws(c) {
            if let Some(begin) = start.take() {
                out.push(&s[begin..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(begin) = start {
        out.push(&s[begin..]);
    }
    out
}

fn re_match(re: &LazyLock<Result<Regex, String>>, s: &str) -> bool {
    re.as_ref().is_ok_and(|compiled| compiled.is_match(s))
}

fn is_ip(s: &str) -> u8 {
    if re_match(&IPV4_REGEX, s) {
        4
    } else if re_match(&IPV6_REGEX, s) {
        6
    } else {
        0
    }
}

fn undef() -> Value {
    json!({ "$undefined": true })
}

fn is_undef(v: &Value) -> bool {
    matches!(v, Value::Object(o) if o.len() == 1 && o.get("$undefined").and_then(Value::as_bool) == Some(true))
}

fn get_prop(v: &Value, key: &str) -> Result<Value, String> {
    match v {
        Value::Null => Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        )),
        _ if is_undef(v) => Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        )),
        Value::Object(o) => {
            let target = if o.len() == 1 {
                o.get("$object").and_then(Value::as_object).unwrap_or(o)
            } else {
                o
            };
            Ok(target.get(key).cloned().unwrap_or_else(undef))
        }
        _ => Ok(undef()),
    }
}

fn get_opt_prop(v: &Value, key: &str) -> Result<Value, String> {
    if v.is_null() || is_undef(v) {
        Ok(undef())
    } else {
        get_prop(v, key)
    }
}

fn js_num(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::Object(o) => match o.get("$num")?.as_str()? {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            "-0" => Some(-0.0),
            _ => None,
        },
        _ => None,
    }
}

fn js_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => {
            let units: Vec<u16> = o
                .get("$utf16")?
                .as_array()?
                .iter()
                .map(|x| u16::try_from(x.as_u64()?).ok())
                .collect::<Option<_>>()?;
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn truthy(v: &Value) -> bool {
    if is_undef(v) {
        return false;
    }
    if let Some(n) = js_num(v) {
        return n != 0.0 && !n.is_nan();
    }
    match v {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.is_empty(),
        Value::Bool(true) | Value::Array(_) | Value::Object(_) => true,
        Value::Number(_) => false,
    }
}

fn num_str(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if n == 0.0 {
        return "0".into();
    }
    if n.abs() >= 1e21 || n.abs() < 1e-6 {
        let text = format!("{n:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let exponent = exponent.parse::<i32>().unwrap_or(0);
        return format!(
            "{mantissa}e{}{exponent}",
            if exponent >= 0 { "+" } else { "" }
        );
    }
    format!("{n}")
}

fn js_text(v: &Value) -> String {
    if is_undef(v) {
        return "undefined".into();
    }
    if let Some(s) = js_str(v) {
        return s;
    }
    if let Some(n) = js_num(v) {
        return num_str(n);
    }
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Array(items) => {
            let mut out = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if !item.is_null() && !is_undef(item) {
                    out.push_str(&js_text(item));
                }
            }
            out
        }
        _ => "[object Object]".into(),
    }
}

fn parse_radix(digits: &str, radix: u32) -> f64 {
    if digits.is_empty()
        || !digits
            .bytes()
            .all(|b| b < 128 && char::from(b).is_digit(radix))
    {
        return f64::NAN;
    }
    u64::from_str_radix(digits, radix).map_or(f64::INFINITY, |v| v as f64)
}

fn string_to_number(text: &str) -> f64 {
    let t = trim_js(text);
    if t.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(digits) = t.strip_prefix(prefix) {
            return parse_radix(digits, radix);
        }
    }
    let (sign, unsigned) = match t.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    if unsigned == "Infinity" {
        return sign * f64::INFINITY;
    }
    if !re_match(&DECIMAL_REGEX, unsigned) {
        return f64::NAN;
    }
    unsigned.parse::<f64>().map_or(f64::NAN, |v| sign * v)
}

fn js_to_number(v: &Value) -> f64 {
    if is_undef(v) {
        return f64::NAN;
    }
    if let Some(n) = js_num(v) {
        return n;
    }
    match v {
        Value::Null => 0.0,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::String(s) => string_to_number(s),
        Value::Array(items) => {
            let mut joined = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    joined.push(',');
                }
                if !item.is_null() && !is_undef(item) {
                    joined.push_str(&js_text(item));
                }
            }
            string_to_number(&joined)
        }
        _ => f64::NAN,
    }
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn is_private_address(host: &str) -> bool {
    let kind = is_ip(host);
    if kind == 6 {
        let lower = host.to_lowercase();
        return lower.starts_with("fc") || lower.starts_with("fd");
    }
    if kind != 4 {
        return false;
    }
    let mut parts = host.split('.');
    let first = parts
        .next()
        .and_then(|p| p.parse::<i32>().ok())
        .unwrap_or(0);
    let second = parts
        .next()
        .and_then(|p| p.parse::<i32>().ok())
        .unwrap_or(0);
    first == 10 || (first == 172 && (16..=31).contains(&second)) || (first == 192 && second == 168)
}

fn is_loopback_or_link_local(host: &str) -> bool {
    let normalized = host.to_lowercase();
    normalized == "::1"
        || normalized.starts_with("fe80:")
        || normalized.starts_with("127.")
        || normalized.starts_with("169.254.")
}

fn is_unsafe_direct_host(host: &str) -> bool {
    trim_js(host).to_lowercase() == "localhost"
        || (is_ip(host) != 0 && is_loopback_or_link_local(host))
}

pub fn build_direct_host_candidates(
    profile: &Value,
    discovered_hosts: &Value,
) -> Result<Vec<String>, String> {
    let discovered: Vec<String> = if is_undef(discovered_hosts) {
        Vec::new()
    } else if let Value::Array(items) = discovered_hosts {
        items
            .iter()
            .map(|item| {
                js_str(item).ok_or_else(|| {
                    "TypeError: discoveredHosts.filter is not a function".to_string()
                })
            })
            .collect::<Result<_, _>>()?
    } else if discovered_hosts.is_null() {
        return Err("TypeError: Cannot read properties of null (reading 'filter')".into());
    } else {
        return Err("TypeError: discoveredHosts.filter is not a function".into());
    };
    let network_route = get_prop(profile, "networkRoute")?;
    let remote_address = get_opt_prop(&network_route, "remoteAddress")?;
    let host_value = get_prop(profile, "host")?;
    let valid: Vec<&String> = discovered
        .iter()
        .filter(|h| is_ip(h) != 0 && !is_loopback_or_link_local(h))
        .collect();
    let mut candidates = Vec::new();
    let mut push = |value: Value| -> Result<(), String> {
        if value.is_null() || is_undef(&value) {
            return Ok(());
        }
        let Some(text) = js_str(&value) else {
            return Err("TypeError: value?.trim is not a function".into());
        };
        if !trim_js(&text).is_empty() && !is_unsafe_direct_host(&text) {
            candidates.push(text);
        }
        Ok(())
    };
    for host in &valid {
        if is_private_address(host) {
            push(Value::String((*host).clone()))?;
        }
    }
    push(remote_address)?;
    push(host_value)?;
    for host in &valid {
        if !is_private_address(host) {
            push(Value::String((*host).clone()))?;
        }
    }
    let mut unique = Vec::new();
    for candidate in candidates {
        if !unique.contains(&candidate) {
            unique.push(candidate);
        }
    }
    unique.truncate(8);
    Ok(unique)
}

pub fn build_direct_host_discovery_command() -> &'static str {
    static COMMAND: LazyLock<String> = LazyLock::new(|| {
        [
        "if command -v hostname >/dev/null 2>&1; then hostname -I 2>/dev/null || true; fi",
        "if command -v ip >/dev/null 2>&1; then ip -o addr show scope global 2>/dev/null | awk '{ value=$4; sub(/\\/.*/, \"\", value); print value }'; fi",
    ].join("\n")
    });
    COMMAND.as_str()
}

pub fn create_direct_transfer_marker(transfer_id: &str) -> String {
    let safe_id: String = transfer_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    format!(
        "shellx-direct-{}",
        if safe_id.is_empty() {
            "transfer"
        } else {
            &safe_id
        }
    )
}

pub fn build_direct_workspace_command(marker: &str) -> String {
    let q = shell_quote(marker);
    [
        "if ! command -v mktemp >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then exit 127; fi".to_string(),
        "workspace=$(mktemp -d \"${TMPDIR:-/tmp}/shellx-direct.XXXXXXXX\") || exit 1".to_string(),
        "chmod 700 \"$workspace\"".to_string(),
        format!("if ! ssh-keygen -q -t ed25519 -N '' -C {q} -f \"$workspace/id_ed25519\" >/dev/null 2>&1; then rm -rf -- \"$workspace\"; exit 1; fi"),
        "(sleep 900; rm -rf -- \"$workspace\") >/dev/null 2>&1 &".to_string(),
        "printf \"SHELLX_DIR=%s\\n\" \"$workspace\"".to_string(),
        "printf \"SHELLX_KEY=\"".to_string(),
        "cat \"$workspace/id_ed25519.pub\"".to_string(),
    ].join("\n")
}

fn split_crlf_lines(output: &str) -> Vec<&str> {
    let bytes = output.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(&output[start..end]);
            start = i + 1;
        }
    }
    lines.push(&output[start..]);
    lines
}

pub fn parse_direct_workspace_output(output: &str) -> Result<Value, String> {
    let lines: Vec<&str> = split_crlf_lines(output)
        .into_iter()
        .map(trim_js)
        .filter(|l| !l.is_empty())
        .collect();
    let directory = lines.iter().find_map(|l| l.strip_prefix("SHELLX_DIR="));
    let public_key = lines.iter().find_map(|l| l.strip_prefix("SHELLX_KEY="));
    let Some(directory) = directory else {
        return Err("Source server returned an invalid direct-transfer workspace.".into());
    };
    if directory.is_empty() || !directory.starts_with('/') || !directory.contains("/shellx-direct.")
    {
        return Err("Source server returned an invalid direct-transfer workspace.".into());
    }
    let Some(public_key) = public_key else {
        return Err("Source server returned an invalid direct-transfer public key.".into());
    };
    if public_key.is_empty() || !re_match(&PUBLIC_KEY_REGEX, public_key) {
        return Err("Source server returned an invalid direct-transfer public key.".into());
    }
    let mut workspace = Map::new();
    workspace.insert("directory".into(), Value::String(directory.to_string()));
    workspace.insert(
        "privateKeyPath".into(),
        Value::String(format!("{}/id_ed25519", directory.trim_end_matches('/'))),
    );
    workspace.insert("publicKey".into(), Value::String(public_key.to_string()));
    Ok(Value::Object(workspace))
}

fn escape_authorized_key_option(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

pub fn build_restricted_authorization(
    public_key: &str,
    marker: &str,
    forced_command: &str,
) -> Result<String, String> {
    let trimmed = trim_js(public_key);
    let fields = if trimmed.is_empty() {
        Vec::new()
    } else {
        split_ws(trimmed)
    };
    let key_type = fields.first().copied().unwrap_or("");
    let Some(key_data) = fields.get(1).copied() else {
        return Err("Cannot authorize an invalid direct-transfer public key.".into());
    };
    let valid_data = !key_data.is_empty()
        && key_data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if key_type != "ssh-ed25519" || !valid_data {
        return Err("Cannot authorize an invalid direct-transfer public key.".into());
    }
    Ok([
        format!(
            "command=\"{}\"",
            escape_authorized_key_option(forced_command)
        ),
        "no-agent-forwarding".to_string(),
        "no-port-forwarding".to_string(),
        "no-pty".to_string(),
        "no-user-rc".to_string(),
        "no-X11-forwarding".to_string(),
    ]
    .join(",")
        + &format!(" {key_type} {key_data} {marker}"))
}

pub fn build_remove_authorization_command(marker: &str) -> String {
    let marker = shell_quote(marker);
    [
        "auth_file=\"$HOME/.ssh/authorized_keys\"".to_string(),
        format!("if [ -f \"$auth_file\" ] && grep -F {marker} \"$auth_file\" >/dev/null 2>&1; then"),
        "  temp_file=\"$auth_file.shellx.$$\"".to_string(),
        format!("  awk -v marker={marker} 'index($0, marker) == 0 {{ print }}' \"$auth_file\" > \"$temp_file\""),
        "  cat \"$temp_file\" > \"$auth_file\"".to_string(),
        "  rm -f -- \"$temp_file\"".to_string(),
        "  chmod 600 \"$auth_file\"".to_string(),
        "fi".to_string(),
    ].join("\n")
}

pub fn build_install_authorization_command(authorization: &str, marker: &str) -> String {
    let cleanup = build_remove_authorization_command(marker);
    let marker = shell_quote(marker);
    let authorization = shell_quote(authorization);
    [
        "set -eu".to_string(),
        "umask 077".to_string(),
        "auth_dir=\"$HOME/.ssh\"".to_string(),
        "auth_file=\"$auth_dir/authorized_keys\"".to_string(),
        "mkdir -p \"$auth_dir\"".to_string(),
        "chmod 700 \"$auth_dir\"".to_string(),
        "touch \"$auth_file\"".to_string(),
        "chmod 600 \"$auth_file\"".to_string(),
        format!("if ! grep -F {marker} \"$auth_file\" >/dev/null 2>&1; then printf '%s\\n' {authorization} >> \"$auth_file\"; fi"),
        format!("(sleep 900\n{cleanup}\n) >/dev/null 2>&1 &"),
    ].join("\n")
}

pub fn build_cleanup_workspace_command(directory: &str) -> Result<String, String> {
    if !directory.starts_with('/') || !directory.contains("/shellx-direct.") {
        return Err("Refusing to clean an invalid direct-transfer workspace.".into());
    }
    Ok(format!("rm -rf -- {}", shell_quote(directory)))
}

fn assert_safe_value(label: &str, value: &Value) -> Result<(), String> {
    if !truthy(value)
        || js_text(value)
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n'))
    {
        return Err(format!("Direct transfer cannot use an invalid {label}."));
    }
    Ok(())
}

fn assert_safe(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.contains(['\0', '\r', '\n']) {
        return Err(format!("Direct transfer cannot use an invalid {label}."));
    }
    Ok(())
}

pub fn build_direct_destination_command(
    kind: &str,
    destination_root: &str,
) -> Result<String, String> {
    assert_safe("destination path", destination_root)?;
    let q = shell_quote(destination_root);
    if kind == "directory" {
        return Ok([format!("mkdir -p -- {q}"), format!("tar -C {q} -xf -")].join(" && "));
    }
    Ok([
        format!("destination={q}"),
        "parent=${destination%/*}".to_string(),
        "[ \"$parent\" = \"$destination\" ] && parent=.".to_string(),
        "[ -n \"$parent\" ] || parent=/".to_string(),
        "mkdir -p -- \"$parent\"".to_string(),
        "cat > \"$destination\"".to_string(),
    ]
    .join("; "))
}

pub fn build_direct_transfer_command(
    destination_profile: &Value,
    request: &Value,
    kind: &str,
    destination_root: &str,
    identity_path: Option<&str>,
) -> Result<String, String> {
    let host_value = get_prop(destination_profile, "host")?;
    assert_safe_value("destination host", &host_value)?;
    let username_value = get_prop(destination_profile, "username")?;
    assert_safe_value("destination username", &username_value)?;
    let source_value = get_prop(request, "sourcePath")?;
    assert_safe_value("source path", &source_value)?;
    assert_safe("destination path", destination_root)?;
    let Some(host) = js_str(&host_value) else {
        return Err("TypeError: destinationProfile.host.startsWith is not a function".into());
    };
    let Some(username) = js_str(&username_value) else {
        return Err("TypeError: destinationProfile.username.trim is not a function".into());
    };
    if host.starts_with('-') || trim_js(&username).starts_with('-') {
        return Err("Direct transfer cannot use an option-like SSH host or username.".into());
    }
    if let Some(identity) = identity_path
        && !identity.is_empty()
    {
        assert_safe("identity path", identity)?;
    }
    let Some(source_path) = js_str(&source_value) else {
        return Err("TypeError: value.replace is not a function".into());
    };
    let raw_port = get_prop(destination_profile, "port")?;
    let port_value = if truthy(&raw_port) {
        js_to_number(&raw_port)
    } else {
        22.0
    };
    let floored = port_value.floor();
    let maxed = if floored.is_nan() {
        f64::NAN
    } else {
        floored.max(1.0)
    };
    let port = if maxed.is_nan() {
        f64::NAN
    } else {
        maxed.min(65535.0)
    }; // recorded-literal: mirrors Math.min(65535, ...) in direct-transfer.ts:197
    let port_text = if port.is_nan() {
        "NaN".to_string()
    } else {
        (port as u32).to_string()
    };
    let identity_option = match identity_path {
        Some(identity) if !identity.is_empty() => {
            format!(" -oIdentitiesOnly=yes -i {}", shell_quote(identity))
        }
        _ => String::new(),
    };
    let common_options = format!(
        "-oBatchMode=yes -oConnectTimeout=5 -oStrictHostKeyChecking=accept-new{identity_option}"
    );
    let destination_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let ssh_target = shell_quote(&format!("{}@{}", trim_js(&username), destination_host));
    let destination_command =
        shell_quote(&build_direct_destination_command(kind, destination_root)?);
    let source_q = shell_quote(&source_path);
    if kind == "directory" {
        return Ok([
            "if ! command -v tar >/dev/null 2>&1 || ! command -v ssh >/dev/null 2>&1; then exit 127; fi".to_string(),
            format!("tar -C {source_q} -cf - . | ssh -T -p {port_text} {common_options} {ssh_target} {destination_command}"),
        ].join("\n"));
    }
    Ok([
        "if ! command -v cat >/dev/null 2>&1 || ! command -v ssh >/dev/null 2>&1; then exit 127; fi".to_string(),
        format!("test -r {source_q} || exit 1"),
        format!("cat -- {source_q} | ssh -T -p {port_text} {common_options} {ssh_target} {destination_command}"),
    ].join("\n"))
}

pub fn describe_direct_transfer_failure(result: Option<&Value>) -> Result<String, String> {
    let Some(result) = result else {
        return Ok("Direct transfer command could not be started.".into());
    };
    if !truthy(result) {
        return Ok("Direct transfer command could not be started.".into());
    }
    let stderr_value = get_prop(result, "stderr")?;
    let Some(stderr_text) = js_str(&stderr_value) else {
        if stderr_value.is_null() {
            return Err("TypeError: Cannot read properties of null (reading 'toLowerCase')".into());
        }
        if is_undef(&stderr_value) {
            return Err(
                "TypeError: Cannot read properties of undefined (reading 'toLowerCase')".into(),
            );
        }
        return Err("TypeError: result.stderr.toLowerCase is not a function".into());
    };
    let stderr = stderr_text.to_lowercase();
    let code = get_opt_prop(result, "code")?;
    if js_num(&code) == Some(127.0) {
        return Ok(
            "Required SSH, CAT, TAR, or key-generation tools are unavailable on the servers."
                .into(),
        );
    }
    if stderr.contains("permission denied") || stderr.contains("authentication failed") {
        return Ok("The destination rejected direct server authentication.".into());
    }
    if stderr.contains("connection timed out")
        || stderr.contains("no route to host")
        || stderr.contains("connection refused")
    {
        return Ok("The destination SSH service is not reachable from the source server.".into());
    }
    Ok("The direct server path failed before completion.".into())
}
