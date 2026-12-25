//! Reads the connections that PuTTY and MobaXterm saved. Their passwords stay there.
use crate::{Result, prompt, terminal::tunnel, vault};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};
use tauri::{AppHandle, Manager};

/// The most connections that one import takes.
pub const LIMIT: usize = 5000;
const FILE_LIMIT: u64 = 16 * 1024 * 1024;
#[cfg(windows)]
const PUTTY: &str = r"Software\SimonTatham\PuTTY\Sessions";

/// What one program has, for the person to choose from.
struct Source {
    app: &'static str,
    place: String,
    sessions: Vec<Value>,
    skipped: Vec<Value>,
}
impl Source {
    fn new(app: &'static str, place: impl Into<String>) -> Self {
        Self {
            app,
            place: place.into(),
            sessions: vec![],
            skipped: vec![],
        }
    }
    fn skip(&mut self, name: &str, reason: &str) {
        self.skipped.push(json!({"name":name,"reason":reason}));
    }
    fn add(&mut self, found: Found) {
        let ssh = found.kind == "ssh";
        let named = ssh || found.kind == "rdp";
        let key = found.key.filter(|key| ssh && !key.is_empty());
        let name = Some(tidy(&found.name, 120)).filter(|name| !name.is_empty());
        let name = name.unwrap_or_else(|| tidy(&found.host, 120));
        let mut profile = json!({"id":"new","name":name,"connectionType":found.kind,
            "host":found.host.trim(),"port":found.port,"username":if named {found.username.trim()} else {""},
            "authType":if key.is_some() {"privateKey"} else {"password"},
            "groupName":tidy(&found.group, 80),"environment":environment(&found.name, &found.group),
            "keepAliveEnabled":false,"keepAliveIntervalSeconds":30,"loggingEnabled":false});
        for (key, value) in found.more {
            profile[key] = value;
        }
        if vault::clean_profile(profile.clone()).is_err() {
            return self.skip(&name, "Its address or port is not valid");
        }
        // The settings of ShellX decide this, unless the program had a value.
        match found.keepalive.filter(|_| ssh) {
            Some(seconds) => {
                profile["keepAliveEnabled"] = json!(true);
                profile["keepAliveIntervalSeconds"] = json!(seconds.clamp(5, 3600));
            }
            None if ssh => profile["keepAliveEnabled"] = Value::Null,
            None => (),
        }
        // Windows could sign in to a stranger's server by looking at a network path,
        // and there are many ways to write one. So only files on drives are used.
        let elsewhere = |key: &String| cfg!(windows) && key.as_bytes().get(1) != Some(&b':');
        let network = key.as_ref().is_some_and(elsewhere);
        let key = key.filter(|key| !elsewhere(key));
        // Other computers get a way into the network of the server only on purpose.
        let mut opened = false;
        for tunnel in profile["tunnels"].as_array_mut().into_iter().flatten() {
            let host = tunnel["listenHost"].as_str().unwrap_or("");
            let ip = host.parse::<std::net::IpAddr>();
            let here = host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback());
            if tunnel["kind"] != "remote" && !here {
                tunnel["autoStart"] = json!(false);
                opened = true;
            }
        }
        let note = if found.hop {
            "Went through another server or a proxy. ShellX connects directly."
        } else if network {
            "Its key file is on the network. Choose the file again before you connect."
        } else if key.as_ref().is_some_and(|key| !Path::new(key).is_file()) {
            "Its key file is not on this computer."
        } else if opened {
            "Other computers could use its tunnels, so those do not start by themselves."
        } else {
            found.note
        };
        self.sessions.push(json!({"profile":profile,"note":note,
            "credentials":vault::clean_credentials(&json!({"privateKeyPath":key}))}));
    }
}

#[derive(Default)]
struct Found {
    name: String,
    kind: &'static str,
    host: String,
    port: u64,
    username: String,
    key: Option<String>,
    group: String,
    keepalive: Option<u64>,
    /// It was reached through a gateway or a proxy.
    hop: bool,
    /// Fields that only this kind of connection has.
    more: Vec<(&'static str, Value)>,
    note: &'static str,
}

/// Everything on this computer, or the file that the person chooses. `None` if they
/// chose nothing.
pub fn find(app: &AppHandle, choose: bool) -> Result<Option<Value>> {
    let sources = if choose {
        let title = "Choose a MobaXterm or PuTTY file";
        let picked = prompt::pick(app, "import/chosen", title, prompt::Pick::Import);
        let Some(file) = picked.and_then(|files| files.into_iter().next()) else {
            return Ok(None);
        };
        vec![read(&file)?]
    } else {
        installed(app)
    };
    let sources = sources.into_iter().map(|source| {
        json!({"app":source.app,"place":source.place,
            "sessions":source.sessions,"skipped":source.skipped})
    });
    Ok(Some(sources.collect()))
}

fn installed(app: &AppHandle) -> Vec<Source> {
    let fixture = prompt::fixture().map(|dir| dir.join("import"));
    let paths = app.path();
    let known = |dir: Option<PathBuf>, rest: &[&str]| {
        dir.map(|dir| rest.iter().fold(dir, |path, part| path.join(part)))
    };
    let (moba, putty) = match &fixture {
        Some(dir) => (vec![dir.join("MobaXterm.ini")], vec![dir.join("putty")]),
        None => (
            [
                known(paths.data_dir().ok(), &["MobaXterm", "MobaXterm.ini"]),
                known(paths.document_dir().ok(), &["MobaXterm", "MobaXterm.ini"]),
            ]
            .into_iter()
            .flatten()
            .collect(),
            [
                known(paths.home_dir().ok(), &[".putty", "sessions"]),
                known(paths.config_dir().ok(), &["putty", "sessions"]),
            ]
            .into_iter()
            .flatten()
            .collect(),
        ),
    };
    let mut found: Vec<Source> = moba.iter().filter_map(|file| read(file).ok()).collect();
    found.extend(putty.iter().filter_map(|dir| putty_folder(dir)));
    #[cfg(windows)]
    if fixture.is_none() {
        found.extend(putty_registry(PUTTY));
    }
    found.retain(|source| !source.sessions.is_empty() || !source.skipped.is_empty());
    found
}

/// Any of the files that hold connections, told apart by their contents.
fn read(file: &Path) -> Result<Source> {
    if fs::metadata(file)?.len() > FILE_LIMIT {
        return Err("This file is too large to be a list of connections.".into());
    }
    let text = decode(&fs::read(file)?);
    let place = file.to_string_lossy();
    let source = if text.lines().any(|line| bookmarks(line.trim())) {
        let drive = place
            .chars()
            .next()
            .filter(|_| place.get(1..2) == Some(":"));
        mobaxterm(&text, place.as_ref(), drive.unwrap_or('C'))
    } else {
        let mut source = Source::new("PuTTY", place.as_ref());
        let mut sessions = registry_file(&text);
        if sessions.is_empty() {
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            sessions.push((name.into_owned(), settings(&text)));
        }
        putty(&mut source, sessions);
        source
    };
    if source.sessions.is_empty() && source.skipped.is_empty() {
        return Err("ShellX found no MobaXterm or PuTTY connections in this file.".into());
    }
    Ok(source)
}

fn bookmarks(line: &str) -> bool {
    line.strip_prefix("[Bookmarks")
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
}

/// One line per connection: `name=...#icon#settings#...`, with settings that are
/// separated by `%` and start with the kind of connection.
fn mobaxterm(text: &str, place: &str, drive: char) -> Source {
    let mut source = Source::new("MobaXterm", place);
    let (mut inside, mut group) = (false, String::new());
    let mut files = vec![];
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') && line.ends_with(']') && !line.contains('#') {
            inside = bookmarks(line);
            group = "MobaXterm".into();
            continue;
        }
        let Some((name, value)) = line.split_once('=').filter(|_| inside) else {
            continue;
        };
        if name == "SubRep" {
            let folders = value.split('\\').map(|part| unescape(part.trim()));
            let folders: Vec<_> = folders.filter(|part| !part.is_empty()).collect();
            if !folders.is_empty() {
                group = folders.join(" / ");
            }
            continue;
        }
        // A name may contain "=", but what is before the first "#" ends with one.
        let Some((head, rest)) = line.split_once('#') else {
            continue;
        };
        let name = unescape(head.rsplit_once('=').map_or(name, |(name, _)| name));
        let Some(fields) = rest.split('#').nth(1) else {
            continue;
        };
        let fields: Vec<_> = fields.split('%').map(unescape).collect();
        let field = |i: usize| fields.get(i).map_or("", |field| field.trim());
        let kind = match field(0) {
            "0" | "7" => "ssh",
            "1" => "telnet",
            "4" => "rdp",
            "5" => "vnc",
            other => {
                let reason = match other {
                    "3" => "XDMCP is not supported",
                    "6" => "FTP is not supported",
                    "8" => "Its line settings are not readable. Add the serial port by hand",
                    "11" => "Web pages are not supported",
                    _ => "This kind of session is not supported",
                };
                source.skip(&tidy(&name, 120), reason);
                continue;
            }
        };
        // "<default>" and "[a saved credential]" are not user names.
        let username = Some(field(3)).filter(|user| !user.starts_with(['<', '[']));
        let ssh = field(0) == "0";
        let found = Found {
            name,
            kind,
            host: field(1).into(),
            port: port(field(2), kind),
            username: username.unwrap_or("").into(),
            key: ssh.then(|| field(14).replace("_CurrentDrive_", &drive.to_string())),
            group: group.clone(),
            keepalive: None,
            hop: ssh && !field(8).is_empty(),
            ..Found::default()
        };
        if field(0) == "7" {
            files.push(found);
        } else {
            source.add(found);
        }
    }
    // ShellX browses files over the SSH connection, so one session is enough.
    for found in files {
        let same = source.sessions.iter().any(|session| {
            let profile = &session["profile"];
            profile["host"] == found.host
                && profile["port"] == found.port
                && profile["username"] == found.username
        });
        if same {
            source.skip(&tidy(&found.name, 120), "Same server as an SSH session");
        } else {
            source.add(found);
        }
    }
    source
}
/// The characters with a meaning in the file are written as names.
fn unescape(text: &str) -> String {
    [
        ("__PTVIRG__", ";"),
        ("__DBLQUO__", "\""),
        ("__PIPE__", "|"),
        ("__DIEZE__", "#"),
        ("__PERCENT__", "%"),
    ]
    .iter()
    .fold(text.to_owned(), |text, (name, sign)| {
        text.replace(name, sign)
    })
}

type Settings = HashMap<String, String>;
fn putty(source: &mut Source, sessions: Vec<(String, Settings)>) {
    for (name, settings) in sessions {
        let name = percent(&name);
        let get = |key: &str| settings.get(key).map_or("", |value| value.trim());
        let number = |key: &str| get(key).parse::<u64>().unwrap_or(0);
        let host = get("HostName");
        // The defaults for new sessions, or settings without a server.
        if host.is_empty() && get("SerialLine").is_empty() || name == "Default Settings" {
            continue;
        }
        let kind = match get("Protocol") {
            "" | "ssh" => "ssh",
            "telnet" => "telnet",
            "raw" => "raw",
            "serial" => {
                match putty_line(&settings) {
                    Some(line) => source.add(Found {
                        name,
                        kind: "serial",
                        host: get("SerialLine").into(),
                        group: "PuTTY".into(),
                        more: vec![("serial", line)],
                        ..Found::default()
                    }),
                    None => source.skip(&tidy(&name, 120), "Its line settings are not supported"),
                }
                continue;
            }
            _ => {
                source.skip(&tidy(&name, 120), "This kind of session is not supported");
                continue;
            }
        };
        let (user, host) = match host.rsplit_once('@') {
            Some((user, host)) if kind == "ssh" => (user, host),
            _ => (get("UserName"), host),
        };
        let minutes = number("PingInterval").saturating_mul(60);
        let seconds = minutes.saturating_add(number("PingIntervalSecs"));
        let (mut more, mut note) = (vec![], "");
        if kind == "ssh" {
            let (tunnels, all) = putty_tunnels(
                get("PortForwardings"),
                number("LocalPortAcceptAll") > 0,
                number("RemotePortAcceptAll") > 0,
            );
            if !all {
                note = "ShellX could not read all of its tunnels.";
            }
            more.push(("tunnels", json!(tunnels)));
            more.push(("x11Forwarding", json!(number("X11Forward") > 0)));
        }
        source.add(Found {
            name,
            kind,
            host: host.into(),
            port: port(get("PortNumber"), kind),
            username: user.into(),
            key: Some(get("PublicKeyFile").into()),
            group: "PuTTY".into(),
            keepalive: Some(seconds).filter(|seconds| *seconds > 0),
            hop: number("ProxyMethod") > 0,
            more,
            note,
        });
    }
}
/// The settings of a serial port. `None` if ShellX has nothing like them.
fn putty_line(settings: &Settings) -> Option<Value> {
    let number = |key: &str, usual: u64| match settings.get(key).map(|value| value.trim()) {
        None | Some("") => Some(usual),
        Some(value) => value.parse().ok(),
    };
    let stop = match number("SerialStopHalfbits", 2)? {
        2 => 1,
        4 => 2,
        _ => return None,
    };
    let parity = match number("SerialParity", 0)? {
        0 => "none",
        1 => "odd",
        2 => "even",
        _ => return None,
    };
    let flow = match number("SerialFlowControl", 1)? {
        0 => "none",
        1 => "xonxoff",
        2 => "rtscts",
        _ => return None,
    };
    Some(
        json!({"baudRate":number("SerialSpeed", 9600)?,"dataBits":number("SerialDataBits", 8)?,
        "stopBits":stop,"parity":parity,"flowControl":flow}),
    )
}
/// `L8080=db.example:5432,R[::1]:2222=localhost:22,D1080=`, where a backslash keeps the
/// meaning of the next character away. Also returns whether every tunnel was readable.
fn putty_tunnels(text: &str, open_here: bool, open_there: bool) -> (Vec<Value>, bool) {
    let mut entries = vec![(String::new(), None::<String>)];
    let mut letters = text.chars();
    while let Some(letter) = letters.next() {
        let Some((key, value)) = entries.last_mut() else {
            break;
        };
        match (letter, value.as_mut()) {
            (',', _) => entries.push((String::new(), None)),
            ('=', None) => *value = Some(String::new()),
            (letter, part) => {
                let letter = if letter == '\\' {
                    letters.next()
                } else {
                    Some(letter)
                };
                part.unwrap_or(key).extend(letter);
            }
        }
    }
    let place = |text: &str| -> Option<(String, u16)> {
        let (host, port) = text.rsplit_once(':').unwrap_or(("", text));
        let host = host.trim_start_matches('[').trim_end_matches(']');
        Some((host.into(), port.parse().ok()?))
    };
    let read = |key: &str, value: &str| -> Option<Value> {
        // 4 and 6 choose the version of the internet protocol.
        let key = key.trim_start_matches(['4', '6']);
        let (kind, open) = match key.chars().next()? {
            'L' => ("local", open_here),
            'D' => ("dynamic", open_here),
            'R' => ("remote", open_there),
            _ => return None,
        };
        let (host, port) = place(&key[1..])?;
        let host = match host.as_str() {
            "" if open => "0.0.0.0",
            "" => "127.0.0.1",
            host => host,
        };
        let mut found = json!({"id":uuid::Uuid::new_v4(),"kind":kind,"listenHost":host,
            "listenPort":port,"autoStart":true});
        if kind != "dynamic" {
            let (host, port) = place(value)?;
            found["targetHost"] = json!(host);
            found["targetPort"] = json!(port);
        }
        tunnel::clean(&found).ok()
    };
    entries.retain(|(key, _)| !key.is_empty());
    let found: Vec<_> = entries
        .iter()
        .filter_map(|(key, value)| read(key, value.as_deref().unwrap_or("")))
        .take(tunnel::LIMIT)
        .collect();
    let all = found.len() == entries.len();
    (found, all)
}
fn putty_folder(dir: &Path) -> Option<Source> {
    let mut sessions = vec![];
    for entry in fs::read_dir(dir).ok()?.flatten().take(LIMIT) {
        if entry
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= FILE_LIMIT)
            && let Ok(bytes) = fs::read(entry.path())
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            sessions.push((name, settings(&decode(&bytes))));
        }
    }
    sessions.sort_by(|a, b| a.0.cmp(&b.0));
    let mut source = Source::new("PuTTY", dir.to_string_lossy());
    putty(&mut source, sessions);
    Some(source)
}
fn settings(text: &str) -> Settings {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}
#[cfg(windows)]
fn putty_registry(path: &str) -> Option<Source> {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};
    let saved = RegKey::predef(HKEY_CURRENT_USER).open_subkey(path).ok()?;
    let mut sessions = vec![];
    for name in saved.enum_keys().flatten().take(LIMIT) {
        let Ok(session) = saved.open_subkey(&name) else {
            continue;
        };
        let values = session.enum_values().flatten().map(|(key, value)| {
            let text = match value.vtype {
                winreg::enums::RegType::REG_DWORD => {
                    session.get_value::<u32, _>(&key).map(|n| n.to_string())
                }
                _ => session.get_value::<String, _>(&key),
            };
            (key, text.unwrap_or_default())
        });
        let values = values.collect();
        sessions.push((name, values));
    }
    let mut source = Source::new("PuTTY", "Saved sessions on this computer");
    putty(&mut source, sessions);
    Some(source)
}
/// A `.reg` file that somebody exported from the registry of Windows.
fn registry_file(text: &str) -> Vec<(String, Settings)> {
    let mut sessions: Vec<(String, Settings)> = vec![];
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if let Some(path) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = path.rsplit_once(r"\PuTTY\Sessions\").map(|(_, name)| name);
            inside = name.is_some();
            sessions.extend(name.map(|name| (name.to_owned(), Settings::new())));
        } else if inside
            && let Some((key, value)) = line.split_once('=')
            && let Some((_, session)) = sessions.last_mut()
        {
            let value = match value.strip_prefix("dword:") {
                Some(hex) => u32::from_str_radix(hex, 16).unwrap_or(0).to_string(),
                None => value
                    .trim_matches('"')
                    .replace(r"\\", "\\")
                    .replace("\\\"", "\""),
            };
            session.insert(key.trim_matches('"').into(), value);
        }
    }
    sessions
}

fn port(text: &str, kind: &str) -> u64 {
    match (text, kind) {
        ("", "telnet") => 23,
        ("", "rdp") => 3389,
        ("", "vnc") => 5900,
        ("", _) => 22,
        (text, _) => text.parse().unwrap_or(0),
    }
}
/// One line of text that fits the field of a profile.
fn tidy(text: &str, limit: usize) -> String {
    let mut units = 0;
    let text = text.replace(char::is_control, " ");
    let kept: String = text
        .trim()
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= limit
        })
        .collect();
    kept.trim_end().into()
}
/// ShellX marks production servers. Only a clear word in a name counts.
fn environment(name: &str, group: &str) -> &'static str {
    let text = format!("{name} {group}").to_lowercase();
    let words: Vec<_> = text
        .split(|c: char| !c.is_alphabetic())
        .filter(|word| !word.is_empty())
        .collect();
    let any = |names: &[&str]| words.iter().any(|word| names.contains(word));
    if any(&["staging", "stage", "stg", "uat", "preprod"]) {
        "staging"
    } else if any(&["prod", "production", "prd"]) {
        "prod"
    } else if any(&["dev", "development", "test", "testing", "qa"]) {
        "dev"
    } else {
        "custom"
    }
}
fn percent(text: &str) -> String {
    let (bytes, mut out, mut i) = (text.as_bytes(), vec![], 0);
    while i < bytes.len() {
        let code = text.get(i + 1..i + 3).filter(|_| bytes[i] == b'%');
        match code.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    decode(&out)
}
/// UTF-16 and UTF-8, or the Western European code page of older programs.
fn decode(bytes: &[u8]) -> String {
    let wide = |read: fn([u8; 2]) -> u16| {
        let units: Vec<_> = bytes[2..]
            .chunks_exact(2)
            .map(|c| read([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, ..] => return wide(u16::from_le_bytes),
        [0xfe, 0xff, ..] => return wide(u16::from_be_bytes),
        _ => (),
    }
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.into();
    }
    const UPPER: &str = "€\u{81}‚ƒ„…†‡ˆ‰Š‹Œ\u{8d}Ž\u{8f}\u{90}‘’“”•–—˜™š›œ\u{9d}žŸ";
    let upper: Vec<_> = UPPER.chars().collect();
    let character = |byte: &u8| match byte {
        0x80..=0x9f => upper[usize::from(byte - 0x80)],
        byte => char::from(*byte),
    };
    bytes.iter().map(character).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOBA: &str = "[Misc]\r\nSome=#98#0%not.a.session%22%x%\r\n[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n\
        web=#109#0%web.example%22%deploy%%-1%-1%%%%%0%0%0%_CurrentDrive_:\\keys\\web.ppk%%-1%0%0%0#MobaFont%10#0# #-1\r\n\
        a=b __DIEZE__1=; logout#109#0%10.0.0.5%2222%<default>%%-1#MobaFont#0# #-1\r\n\
        web files=#140#7%web.example%22%deploy%-1#MobaFont#0# #-1\r\n\
        desk=#91#4%desk.example%%WORK\\x#MobaFont#0# #-1\r\n\
        screen=#128#5%desk.example%5901%-1#MobaFont#0# #-1\r\n\
        cable=#131#8%-2%100115200#MobaFont#0# #-1\r\n\
        broken=#109#0%%22%x#MobaFont#0# #-1\r\n\
        note=nothing\r\n\
        [Bookmarks_1]\r\nSubRep=Clients\\Acme Production\r\nImgNum=41\r\n\
        old=#98#1%switch.example%%[saved]%#MobaFont#0# #-1\r\n\
        inner=#109#0%inner.example%22%root%%-1%-1%%gate.example%22%me%#MobaFont#0# #-1\r\n\
        [Other]\r\nlast=#109#0%no.example%22%x#\r\n";

    fn names(list: &[Value]) -> Vec<&str> {
        fn name(entry: &Value) -> &str {
            let own = entry["name"].as_str();
            own.or(entry["profile"]["name"].as_str()).unwrap()
        }
        list.iter().map(name).collect()
    }

    #[test]
    fn mobaxterm_sessions_keep_folder_key_and_port() {
        let source = mobaxterm(MOBA, "x", 'D');
        assert_eq!(
            names(&source.sessions),
            ["web", "a=b #1", "desk", "screen", "old", "inner"]
        );
        let at = |i: usize| &source.sessions[i];
        assert!(
            at(0)["profile"]["authType"] == "privateKey"
                && at(0)["profile"]["groupName"] == "MobaXterm"
        );
        assert_eq!(at(0)["credentials"]["privateKeyPath"], r"D:\keys\web.ppk");
        assert!(at(0)["note"].as_str().unwrap().contains("key file"));
        assert!(at(0)["profile"]["keepAliveEnabled"].is_null());
        let second = &at(1)["profile"];
        assert!(second["host"] == "10.0.0.5" && second["port"] == 2222 && second["username"] == "");
        let desk = &at(2)["profile"];
        assert!(desk["connectionType"] == "rdp" && desk["port"] == 3389);
        assert_eq!(desk["username"], r"WORK\x");
        let screen = &at(3)["profile"];
        assert!(screen["connectionType"] == "vnc" && screen["port"] == 5901);
        assert_eq!(screen["username"], "");
        let telnet = &at(4)["profile"];
        assert!(telnet["connectionType"] == "telnet" && telnet["port"] == 23);
        assert!(
            telnet["groupName"] == "Clients / Acme Production" && telnet["environment"] == "prod"
        );
        assert!(at(5)["note"].as_str().unwrap().contains("another server"));
        assert_eq!(names(&source.skipped), ["cable", "broken", "web files"]);
    }

    #[test]
    fn putty_tunnels_and_serial_ports_come_along() {
        let read = |settings: &[(&str, &str)]| {
            let mut source = Source::new("PuTTY", "x");
            let settings = settings.iter().map(|(k, v)| ((*k).into(), (*v).into()));
            putty(&mut source, vec![("s".into(), settings.collect())]);
            source
        };
        let tunnels = r"4L8080=db.example:5432,R[::1]\:2222=localhost:22,D1080=,L9=gone";
        let source = read(&[
            ("HostName", "h.example"),
            ("PortForwardings", tunnels),
            ("LocalPortAcceptAll", "1"),
            ("X11Forward", "1"),
        ]);
        let session = &source.sessions[0];
        assert!(session["note"].as_str().unwrap().contains("tunnels"));
        assert_eq!(session["profile"]["x11Forwarding"], true);
        let found = session["profile"]["tunnels"].as_array().unwrap();
        let short = |t: &Value| {
            let end = format!("{} {}", t["targetHost"], t["targetPort"]);
            format!(
                "{} {} {} {end}",
                t["kind"], t["listenHost"], t["listenPort"]
            )
            .replace('"', "")
        };
        assert_eq!(
            found.iter().map(short).collect::<Vec<_>>(),
            [
                "local 0.0.0.0 8080 db.example 5432",
                "remote ::1 2222 localhost 22",
                "dynamic 0.0.0.0 1080 null null"
            ]
        );
        // Those that other computers can use wait for the person.
        let starts: Vec<_> = found.iter().map(|t| t["autoStart"] == true).collect();
        assert_eq!(starts, [false, true, false]);

        let port = if cfg!(windows) {
            "COM7"
        } else {
            "/dev/ttyUSB0"
        };
        let line = |parity: &str| {
            read(&[
                ("Protocol", "serial"),
                ("SerialLine", port),
                ("SerialSpeed", "115200"),
                ("SerialStopHalfbits", "4"),
                ("SerialParity", parity),
                ("SerialFlowControl", "2"),
            ])
        };
        let serial = &line("2").sessions[0]["profile"];
        assert!(serial["connectionType"] == "serial" && serial["host"] == port);
        assert_eq!(
            serial["serial"],
            json!({"baudRate":115200,"dataBits":8,"stopBits":2,"parity":"even","flowControl":"rtscts"})
        );
        assert_eq!(names(&line("3").skipped), ["s"]);
    }

    #[test]
    fn putty_sessions_are_the_same_from_a_folder_and_a_registry_file() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
        write("Default%20Settings", "HostName=ignored.example\n");
        write("empty", "HostName=\nProtocol=ssh\n");
        write(
            "my%20server%20%23%31",
            "HostName=root@box.example\nProtocol=ssh\nPortNumber=2200\nUserName=no\nPingInterval=1\nPingIntervalSecs=5\nProxyMethod=0\n",
        );
        write("modem", "HostName=\nProtocol=serial\nSerialLine=disk\n");
        write(
            "raw",
            "HostName=raw.example\nProtocol=raw\nPortNumber=9000\nUserName=x\n",
        );
        write(
            "strange",
            "HostName=h.example\nPortNumber=22\nPingInterval=18446744073709551615\nPingIntervalSecs=9\n",
        );
        let folder = putty_folder(dir.path()).unwrap();
        assert_eq!(names(&folder.sessions), ["my server #1", "raw", "strange"]);
        let strange = &folder.sessions[2]["profile"];
        assert_eq!(strange["keepAliveIntervalSeconds"], 3600);
        assert_eq!(names(&folder.skipped), ["modem"]);
        let first = &folder.sessions[0]["profile"];
        assert!(first["username"] == "root" && first["host"] == "box.example");
        assert!(first["keepAliveEnabled"] == true && first["keepAliveIntervalSeconds"] == 65);

        let text = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Default%20Settings]\r\n\"HostName\"=\"\"\r\n\r\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\caf%E9]\r\n\"HostName\"=\"box.example\"\r\n\"PortNumber\"=dword:00000898\r\n\"PublicKeyFile\"=\"C:\\\\keys\\\\a.ppk\"\r\n\"Protocol\"=\"ssh\"\r\n[HKEY_CURRENT_USER\\Software\\Other]\r\n\"HostName\"=\"wrong\"\r\n";
        let file = dir.path().join("putty.reg");
        let wide: Vec<u8> = [0xfeff]
            .into_iter()
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        fs::write(&file, wide).unwrap();
        let source = read(&file).unwrap();
        assert_eq!(names(&source.sessions), ["café"]);
        assert!(source.sessions[0]["profile"]["port"] == 2200 && source.app == "PuTTY");
        assert_eq!(
            source.sessions[0]["credentials"]["privateKeyPath"],
            r"C:\keys\a.ppk"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_key_is_only_looked_for_on_a_drive() {
        let note = |key: &str| {
            let mut source = Source::new("PuTTY", "x");
            let settings = [("HostName", "h.example"), ("PublicKeyFile", key)];
            let settings = settings.map(|(key, value)| (key.into(), value.into()));
            putty(&mut source, vec![("s".into(), settings.into())]);
            let session = &source.sessions[0];
            assert_eq!(session["profile"]["authType"], "privateKey");
            let kept = session["credentials"]["privateKeyPath"].is_string();
            (session["note"].as_str().unwrap().to_owned(), kept)
        };
        let (missing, kept) = note(r"C:\no such folder\a.ppk");
        assert!(missing.contains("not on this computer") && kept);
        for key in [
            r"\\server.invalid\a.ppk",
            "//server.invalid/a.ppk",
            r"\/server.invalid/a.ppk",
            r"\??\UNC\server.invalid\a.ppk",
        ] {
            let (network, kept) = note(key);
            assert!(network.contains("on the network") && !kept, "{key}");
        }
    }

    #[test]
    fn other_files_are_refused_and_old_encodings_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("MobaXterm.ini");
        for text in [
            "",
            "hello",
            "[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n",
            "[Bookmarksx]\r\na=#1#0%h%22%u#",
        ] {
            fs::write(&file, text).unwrap();
            assert!(read(&file).is_err(), "{text}");
        }
        fs::write(
            &file,
            b"[Bookmarks]\r\nM\xfcnchen \x80=#109#0%h.example%22%u#\r\n",
        )
        .unwrap();
        assert_eq!(names(&read(&file).unwrap().sessions), ["München €"]);
        assert_eq!(percent("100%"), "100%");
        assert_eq!(percent("%zz%41é"), "%zzAé");
        assert_eq!(tidy(&"é".repeat(200), 120).chars().count(), 120);
    }

    #[test]
    fn only_clear_names_set_the_environment() {
        for (name, wanted) in [
            ("prod1", "prod"),
            ("web-production", "prod"),
            ("my product", "custom"),
            ("preprod", "staging"),
            ("db.test", "dev"),
            ("latest", "custom"),
        ] {
            assert_eq!(environment(name, "MobaXterm"), wanted, "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn putty_sessions_are_read_from_the_registry() {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let path = format!(r"Software\ShellX test {}", uuid::Uuid::new_v4());
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let (session, _) = user.create_subkey(format!(r"{path}\my%20box")).unwrap();
        session.set_value("HostName", &"box.example").unwrap();
        session.set_value("PortNumber", &2222u32).unwrap();
        session.set_value("Protocol", &"ssh").unwrap();
        let found = putty_registry(&path);
        user.delete_subkey_all(&path).unwrap();
        let found = found.unwrap();
        assert_eq!(names(&found.sessions), ["my box"]);
        assert_eq!(found.sessions[0]["profile"]["port"], 2222);
        assert!(putty_registry(&path).is_none());
    }
}
