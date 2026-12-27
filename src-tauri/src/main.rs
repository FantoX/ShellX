#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod ai;
mod bulk;
mod compare;
mod desktop;
mod editor;
mod electron;
mod files;
mod import;
mod js;
mod monitor;
mod prompt;
mod relay;
mod remote;
mod scanner;
mod secret;
mod terminal;
mod update;
mod vault;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use tauri::{Emitter, Manager, menu::Menu};
use terminal::{Link, Request, Terminal};
type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| format!("Invalid {k}").into())
}
struct Backend {
    files: files::Registry,
    vault: vault::Vault,
    sessions: HashMap<String, Terminal>,
    bulk: bulk::Jobs,
}
type Shared = Mutex<Backend>;
impl Backend {
    fn link(&self, id: &str) -> Result<Arc<Link>> {
        let terminal = self.sessions.get(id).ok_or("Terminal closed")?;
        Ok(terminal.link.clone())
    }
    /// Skips the failing SFTP attempt next time. Losing that is harmless.
    fn remember_file_access(&mut self, id: &str) {
        let Some(terminal) = self.sessions.get(id) else {
            return;
        };
        let shell = terminal.link.shell_files.load(Ordering::Acquire);
        if let Some(profile) = &terminal.profile
            && self.vault.prefers_shell_files(profile) != shell
        {
            let method = if shell { "ssh-shell" } else { "sftp" };
            let _ = self.vault.remember_file_access(profile, method);
        }
    }
    /// An SSH login that remote commands can use, with its profile.
    fn ssh(&self, id: &str) -> Result<(Arc<terminal::ssh::Handle>, Value)> {
        let missing = "Connection details require an active SSH connection.";
        let terminal = self.sessions.get(id).ok_or(missing)?;
        let session = terminal.link.ssh.get().ok_or(missing)?;
        Ok((session.clone(), terminal.profile.clone().ok_or(missing)?))
    }
}
fn lock(shared: &Shared) -> Result<MutexGuard<'_, Backend>> {
    shared.lock().map_err(|_| "Backend unavailable".into())
}

#[tauri::command]
async fn shellx(
    window: tauri::WebviewWindow,
    channel: String,
    payload: Value,
) -> std::result::Result<Value, String> {
    if window.label() != "main" {
        return Err("Unknown window".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        dispatch(window, &channel, payload).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
/// Waits for the next change of a remote desktop. The picture travels as bytes, not
/// as text, and the page asks again when it has drawn it.
#[tauri::command]
async fn screen(
    window: tauri::WebviewWindow,
    connection_id: String,
    viewer: String,
) -> std::result::Result<tauri::ipc::Response, String> {
    if window.label() != "main" {
        return Err("Unknown window".into());
    }
    let link = {
        let shared = window.state::<Shared>();
        let state = lock(&shared).map_err(|e| e.to_string())?;
        state.link(&connection_id).map_err(|e| e.to_string())?
    };
    tokio::select! {
        frame = link.screen.frame(&viewer) => Ok(tauri::ipc::Response::new(frame)),
        // An empty answer from time to time keeps the page from waiting for nothing.
        () = tokio::time::sleep(Duration::from_secs(10)) => Ok(tauri::ipc::Response::new(vec![])),
        () = link.cancelled() => Err("The connection is closed.".into()),
    }
}
fn shell_result(result: Result<()>) -> Value {
    match result {
        Ok(()) => json!({"success":true}),
        Err(e) => json!({"success":false,"error":e.to_string()}),
    }
}
fn dispatch(w: tauri::WebviewWindow, channel: &str, p: Value) -> Result<Value> {
    let app = w.app_handle().clone();
    let runtime = tokio::runtime::Handle::current();
    match channel {
        "shell:open-url" | "shell:open-trusted-external-url" => {
            return Ok(shell_result(editor::open_url(
                &app,
                p.as_str().unwrap_or(""),
                channel == "shell:open-trusted-external-url",
            )));
        }
        "app:info" => {
            return Ok(
                json!({"appName":"ShellX","appVersion":app.package_info().version.to_string(),
            "buildVersion":app.package_info().version.to_string(),"tauriVersion":tauri::VERSION,
            "webviewVersion":tauri::webview_version().unwrap_or_else(|_| "Unknown".into()),"platform":std::env::consts::OS,"arch":std::env::consts::ARCH,
            "mode":if cfg!(debug_assertions){"Development"}else{"Packaged"}}),
            );
        }
        "window:minimize" => {
            w.minimize()?;
            return Ok(Value::Null);
        }
        "window:close" => {
            desktop::background(&w)?;
            return Ok(Value::Null);
        }
        "window:show-exit-menu" => {
            w.popup_menu(&Menu::with_items(&app, &[&desktop::exit_item(&app)?])?)?;
            return Ok(Value::Null);
        }
        "window:is-maximized" => return Ok(json!(w.is_maximized()?)),
        "window:toggle-maximize" => {
            if w.is_maximized()? {
                w.unmaximize()?
            } else {
                w.maximize()?
            }
            return Ok(json!(w.is_maximized()?));
        }
        "dialog:confirm" => {
            let question = p.as_str().ok_or("Invalid question")?;
            return Ok(json!(prompt::confirm(&app, "question", "ShellX", question)));
        }
        // Asks WSL for its distributions, which can take seconds.
        "terminal:list-local-profiles" => return Ok(terminal::profiles()),
        "serial:list-ports" => return Ok(terminal::serial::ports()),
        // Work before the vault is open, because none of them touches it.
        "update:check" => return runtime.block_on(app.state::<update::Updates>().check(&app)),
        "update:download" => {
            runtime.block_on(app.state::<update::Updates>().download(&app))?;
            return Ok(Value::Null);
        }
        "update:install" => {
            app.state::<update::Updates>().install(&app)?;
            return Ok(Value::Null);
        }
        _ => (),
    }
    let shared = app.state::<Shared>();
    if channel == "upgrade:begin" {
        return upgrade(&app, &shared);
    }
    let mut state = lock(&shared)?;
    match channel {
        "security:status" => return Ok(state.vault.status()),
        "security:setup" => {
            let password = (!p["password"].is_null())
                .then(|| field(&p, "password"))
                .transpose()?;
            let ask = p["askForPasswordOnOpen"]
                .as_bool()
                .ok_or("Invalid master password prompt setting.")?;
            state.vault.setup(password, ask)?;
            return Ok(state.vault.status());
        }
        "security:set-password" => {
            let ask = p["askForPasswordOnOpen"]
                .as_bool()
                .ok_or("Invalid master password prompt setting.")?;
            state.vault.set_password(field(&p, "password")?, ask)?;
            return Ok(state.vault.status());
        }
        "security:unlock" => {
            let password = p.as_str().ok_or("Invalid password")?;
            state.vault.unlock(password)?;
            return Ok(state.vault.status());
        }
        "security:set-ask-for-password-on-open" => {
            let ask = p
                .as_bool()
                .ok_or("Invalid master password prompt setting.")?;
            state.vault.ask_on_open(ask)?;
            return Ok(state.vault.status());
        }
        "security:lock" if !state.vault.has_password() => {
            return Err(vault::NEEDS_PASSWORD.into());
        }
        "security:lock" | "security:reset-app-data" => {
            state.files.clear();
            state.bulk.clear();
            state.sessions.clear();
            if channel == "security:lock" {
                state.vault.lock()
            } else {
                state.vault.reset()?
            }
            return Ok(state.vault.status());
        }
        _ if !state.vault.unlocked() => return Err("Vault locked".into()),
        "session:list" => return state.vault.list(),
        "session:save" | "session:remove" => {
            return state.vault.change(&p, channel == "session:remove");
        }
        "session:import-preview" => {
            drop(state);
            let Some(mut sources) = import::find(&app, p == "file")? else {
                return Ok(Value::Null);
            };
            let state = lock(&shared)?;
            for source in sources.as_array_mut().into_iter().flatten() {
                for session in source["sessions"].as_array_mut().into_iter().flatten() {
                    session["known"] = json!(state.vault.knows(&session["profile"]));
                }
            }
            return Ok(sources);
        }
        "session:import" => return state.vault.import(&p),
        "clipboard:read-text" => return Ok(json!(desktop::copied()?)),
        "clipboard:write-text" => {
            desktop::copy(p.as_str().ok_or("Invalid text")?)?;
        }
        "session:keepalive" => {
            let id = field(&p, "connectionId")?;
            let enabled = p["enabled"].as_bool().ok_or("Invalid keepalive state")?;
            let seconds = p["intervalSeconds"]
                .as_u64()
                .filter(|n| (5..=3600).contains(n))
                .ok_or("Invalid keepalive interval")?;
            let terminal = state.sessions.get_mut(id).ok_or("Terminal closed")?;
            let profile = terminal
                .profile
                .as_mut()
                .filter(|v| v["connectionType"] == "ssh")
                .ok_or("Keepalive requires SSH")?;
            terminal
                .tx
                .try_send(Request::Keepalive(
                    enabled.then(|| Duration::from_secs(seconds)),
                ))
                .map_err(|_| "SSH busy or closed")?;
            profile["keepAliveEnabled"] = json!(enabled);
            profile["keepAliveIntervalSeconds"] = json!(seconds);
        }
        "terminal:start-local" | "session:connect" | "session:reconnect" => {
            let reconnect = channel == "session:reconnect";
            let p = if reconnect {
                let id = p.as_str().ok_or("Invalid connection")?;
                let profile = state
                    .sessions
                    .get(id)
                    .and_then(|s| s.profile.clone())
                    .ok_or("No active session for reconnect")?;
                state.files.editors.disconnect(id);
                state.sessions.remove(id);
                w.emit(
                    "terminal:status",
                    json!({"connectionId":id,"status":"reconnecting"}),
                )?;
                profile
            } else {
                p
            };
            let local = channel == "terminal:start-local";
            let id = uuid::Uuid::parse_str(field(&p, "connectionId")?)?.to_string();
            if state.sessions.contains_key(&id) {
                return Err("Duplicate terminal".into());
            }
            let p = if local || reconnect {
                p
            } else {
                state.vault.resolve(p)?
            };
            let sessions = state.sessions.values();
            let open_tunnels: Vec<_> = sessions.flat_map(|s| s.link.tunnels.ids()).collect();
            let (tx, rx) = tokio::sync::mpsc::channel(256);
            let link = Link::new();
            link.shell_files.store(
                !local && state.vault.prefers_shell_files(&p),
                Ordering::Release,
            );
            state.sessions.insert(
                id.clone(),
                Terminal {
                    tx,
                    profile: (!local).then(|| p.clone()),
                    live: link.live.clone(),
                    link: link.clone(),
                },
            );
            drop(state);
            let start = std::time::Instant::now();
            let started = terminal::start(
                app.clone(),
                id.clone(),
                &p,
                local,
                link.clone(),
                rx,
                open_tunnels,
            );
            if let Err(e) = started {
                if link.active() {
                    let status = if reconnect { "disconnected" } else { "error" };
                    let _ = w.emit(
                        "terminal:status",
                        json!({"connectionId":id,"status":status,"message":e.to_string()}),
                    );
                }
                remove(&app, &id, &link.live);
                return Err(e);
            }
            if let Some(route) = link.route.get() {
                let mut state = lock(&shared)?;
                if let Some(profile) = state.sessions.get_mut(&id).and_then(|s| s.profile.as_mut())
                {
                    profile["networkRoute"] = route.clone();
                }
                // Losing the shortcut for next time must not fail this connection.
                let _ = state.vault.remember_route(&p["id"], route);
            }
            return Ok(json!({"connectionId":id,"latencyMs":start.elapsed().as_millis()}));
        }
        "terminal:stop-local" | "session:disconnect" => {
            let id = p.as_str().ok_or("Invalid connection")?;
            state.files.editors.disconnect(id);
            state.sessions.remove(id);
        }
        "terminal:ack" => state
            .link(p.as_str().ok_or("Invalid connection")?)?
            .flow
            .ack(),
        "tunnel:list" | "tunnel:start" | "tunnel:stop" => {
            let id = field(&p, "connectionId")?;
            let link = state.link(id)?;
            // The tunnels belong to the session, whichever tab of it carries them.
            let saved = |s: &Terminal| s.profile.as_ref().map(|p| p["id"].clone());
            let own = state.sessions.get(id).and_then(saved);
            let others = state.sessions.iter().filter(|(other, _)| *other != id);
            let others = others.filter(|(_, s)| own.is_some() && saved(s) == own);
            let others: Vec<_> = others.map(|(_, s)| s.link.clone()).collect();
            drop(state);
            if channel != "tunnel:list" {
                let starts = channel == "tunnel:start";
                let tunnel = if starts {
                    &p["tunnel"]["id"]
                } else {
                    &p["tunnelId"]
                };
                let tunnel = tunnel.as_str().ok_or("Missing tunnel")?;
                for link in &others {
                    runtime.block_on(terminal::tunnel::stop(link, tunnel))?;
                }
                if starts {
                    runtime.block_on(terminal::tunnel::start(&link, &p["tunnel"]))?;
                } else {
                    runtime.block_on(terminal::tunnel::stop(&link, tunnel))?;
                }
            }
            return Ok(terminal::tunnel::status(&link, &others));
        }
        "screen:input" => {
            let id = field(&p, "connectionId")?;
            let session = state.sessions.get(id).ok_or("The connection is closed.")?;
            let profile = session.profile.as_ref().ok_or("Invalid input")?;
            let shares = profile["desktop"]["clipboard"] != false;
            let events = terminal::screen::events(&p["events"], || {
                shares.then(|| desktop::copied().ok()).flatten()
            })?;
            let sent = session.tx.try_send(Request::Screen(events));
            sent.map_err(|_| "The remote desktop is busy or closed.")?;
        }
        "session:metrics" => {
            let id = p.as_str().ok_or("Invalid connection id.")?;
            let link = state.link(id)?;
            drop(state);
            return runtime.block_on(monitor::metrics(id, &link));
        }
        "session:processes" | "session:kill-process" => {
            let link = state.link(field(&p, "connectionId")?)?;
            drop(state);
            return if channel == "session:processes" {
                runtime.block_on(monitor::processes(&p, &link))
            } else {
                runtime.block_on(monitor::kill(&p, &link))
            };
        }
        "scanner:scan" => {
            let options = scanner::options(&p)?;
            let (mut targets, mut warnings) = (vec![], vec![]);
            for id in scanner::connections(&p)? {
                match state.ssh(id) {
                    Ok((session, profile)) => targets.push(scanner::Target {
                        connection: id.into(),
                        profile,
                        session,
                    }),
                    Err(e) => warnings.push(e.to_string()),
                }
            }
            drop(state);
            return runtime.block_on(scanner::scan(targets, warnings, &options));
        }
        "bulk:execute" => {
            let connections = app.clone();
            let run: bulk::Run = Arc::new(move |id, command, limit| {
                let shared = connections.state::<Shared>();
                let session = lock(&shared).and_then(|state| state.ssh(&id));
                Box::pin(async move {
                    let (session, _) = session.map_err(
                        |_| "Remote command execution requires an active SSH connection.",
                    )?;
                    let message = "Remote command execution timed out.";
                    terminal::ssh::exec(&session, &command, None, BULK_OUTPUT, limit, message).await
                })
            });
            return state.bulk.execute(&p, run, bulk_events(&app));
        }
        "bulk:list" => return Ok(state.bulk.list()),
        "bulk:cancel" => {
            let id = p.as_str().filter(|id| !id.is_empty());
            let id = id.ok_or("Invalid bulk job id.")?;
            return Ok(json!(state.bulk.cancel(id, &bulk_events(&app))));
        }
        "ai:profiles-list" => return ai::list(&mut state.vault),
        "ai:profile-save" => return ai::save(&mut state.vault, &p),
        "ai:profile-remove" => {
            return ai::remove(
                &mut state.vault,
                p.as_str().ok_or("Invalid AI profile id.")?,
            );
        }
        "ai:models-list" => {
            let profile = ai::profile(&state.vault, field(&p, "profileId")?)?;
            drop(state);
            return runtime.block_on(ai::models(profile, p["apiKey"].as_str()));
        }
        "ai:chat" => {
            ai::check_chat(&p)?;
            let profile = ai::profile(&state.vault, field(&p, "profileId")?)?;
            drop(state);
            return runtime.block_on(ai::chat(&app, profile, &p));
        }
        "terminal:input" | "terminal:resize" => {
            let session = state
                .sessions
                .get(field(&p, "connectionId")?)
                .ok_or("Terminal closed")?;
            if channel == "terminal:input" {
                let text = p["data"]
                    .as_str()
                    .filter(|s| s.len() <= 1024 * 1024)
                    .ok_or("Invalid input")?;
                // Match the remote terminal input guard in SSHSessionManager.
                let mut text = text.to_owned();
                if session.profile.is_some() {
                    text.retain(|ch| ch != '\u{13}');
                }
                if text.is_empty() {
                    return Ok(Value::Null);
                }
                let length = text.len();
                session.link.queue(length)?;
                if session.tx.try_send(Request::Input(text)).is_err() {
                    session.link.sent(length);
                    return Err("Terminal busy or closed".into());
                }
            } else if channel == "terminal:resize" {
                session
                    .tx
                    .try_send(Request::Resize(terminal::size(&p)?))
                    .map_err(|_| "Terminal busy or closed")?;
            }
        }
        "dialog:select-private-key" | "dialog:show-save-dialog" => {
            let generation = state.files.generation;
            drop(state);
            let save = channel == "dialog:show-save-dialog";
            let selected = if save {
                files::save_dialog(&app, &p)?
            } else {
                files::select_key(&app)
            };
            let Some(path) = selected else {
                return Ok(Value::Null);
            };
            let replace = path.try_exists()?;
            if replace && !path.symlink_metadata()?.is_file() {
                return Err("Choose a regular file".into());
            }
            let mut state = shared.lock().map_err(|_| "Backend unavailable")?;
            if generation != state.files.generation || !state.vault.unlocked() {
                return Err("Vault changed".into());
            }
            if save {
                state.files.saves.insert(path.clone(), replace);
            }
            return Ok(json!(path));
        }
        "shell:write-text-file" => {
            let result = (|| -> Result<()> {
                let path = std::path::Path::new(field(&p, "filePath")?);
                let contents = p["contents"].as_str().ok_or("Invalid file contents")?;
                let replace = state
                    .files
                    .saves
                    .remove(path)
                    .ok_or("Choose a save destination first")?;
                drop(state);
                files::write_export(path, replace, contents)
            })();
            return Ok(match result {
                Ok(()) => json!({"success":true}),
                Err(e) => json!({"success":false,"error":e.to_string()}),
            });
        }
        "shell:prepare-open-temp-path" => {
            return state
                .files
                .editors
                .prepare(p.as_str().ok_or("Missing file name")?);
        }
        "shell:cleanup-temp" => return Ok(state.files.editors.cleanup()),
        "shell:open-path" | "shell:open-external" => {
            return Ok(shell_result(
                state
                    .files
                    .editors
                    .launch(&p, channel == "shell:open-external"),
            ));
        }
        "sftp:cancel-relay" => {
            return Ok(json!(
                state
                    .files
                    .relays
                    .cancel(p.as_str().ok_or("Invalid relay ID")?)
            ));
        }
        "sftp:relay" => {
            let id = field(&p, "transferId")?.to_string();
            let job = relay::Job::new(app.clone(), &state.sessions, p)?;
            let flag = state.files.relays.start(&id)?;
            drop(state);
            let result = job.run(&flag);
            shared
                .lock()
                .map_err(|_| "Backend unavailable")?
                .files
                .relays
                .finish(&id, &flag);
            return result;
        }
        "sftp:watch-open-file" => {
            let tx = state
                .sessions
                .get(field(&p, "connectionId")?)
                .ok_or("Session closed")?
                .tx
                .clone();
            return state.files.editors.watch(&p, app.clone(), tx);
        }
        "sftp:unwatch-open-file" => state
            .files
            .editors
            .unwatch(p.as_str().ok_or("Invalid watcher")?),
        "dialog:show-open-dialog" if p["properties"] == json!(["openFile"]) => {
            let generation = state.files.generation;
            drop(state);
            let title = "Choose an application to open the remote file";
            let found = prompt::pick(&app, "editor", title, prompt::Pick::File);
            let Some(path) = found.and_then(|paths| paths.into_iter().next()) else {
                return Ok(Value::Null);
            };
            let mut state = shared.lock().map_err(|_| "Backend unavailable")?;
            if state.files.generation != generation || !state.vault.unlocked() {
                return Err("Vault changed".into());
            }
            return state.files.editors.allow_app(path);
        }
        "dialog:show-open-dialog" => {
            let folder = match &p["properties"] {
                a if *a == json!(["openDirectory"]) => true,
                a if *a == json!(["openFile", "multiSelections"]) => false,
                _ => return Err("Unsupported picker".into()),
            };
            let generation = state.files.generation;
            drop(state);
            let Some(paths) = files::pick(&app, folder) else {
                return Ok(Value::Null);
            };
            let mut state = shared.lock().map_err(|_| "Backend unavailable")?;
            if generation != state.files.generation || !state.vault.unlocked() {
                return Err("Vault changed".into());
            }
            return state.files.grant(paths, folder);
        }
        "sftp:pause-transfer" | "sftp:resume-transfer" | "sftp:cancel-transfer" => {
            return Ok(json!(
                state
                    .files
                    .control(channel, p.as_str().ok_or("Invalid transfer ID")?)
            ));
        }
        cmd if cmd.starts_with("sftp:") => {
            let tx = state
                .sessions
                .get(field(&p, "connectionId")?)
                .ok_or("Terminal closed")?
                .tx
                .clone();
            let generation = state.files.generation;
            let op = if cmd == "sftp:compare-file" {
                let path = files::remote(&p, "path")?;
                let target = if p["targetPath"].is_null() {
                    drop(state);
                    let Some(target) = compare::select(&app) else {
                        return Ok(Value::Null);
                    };
                    state = shared.lock().map_err(|_| "Backend unavailable")?;
                    if generation != state.files.generation || !state.vault.unlocked() {
                        return Err("Vault changed".into());
                    }
                    target
                } else {
                    compare::Target::Remote(files::remote(&p, "targetPath")?)
                };
                files::Operation::Compare(path, target)
            } else {
                state.files.prepare(cmd, &p, app.clone())?
            };
            let transfer = matches!(op, files::Operation::Transfer(_));
            let (reply, rx) = mpsc::sync_channel(1);
            let sent = tx.try_send(Request::File(op, reply)).is_ok();
            drop(tx);
            drop(state);
            let result: Result<Value> = if !sent {
                Err("Session busy or closed".into())
            } else if transfer {
                rx.recv()
                    .map_err(|_| "Session closed".to_owned())
                    .and_then(|v| v)
                    .map_err(Into::into)
            } else {
                Ok(rx.recv_timeout(Duration::from_secs(25))??)
            };
            if !transfer && result.is_ok() {
                lock(&shared)?.remember_file_access(field(&p, "connectionId")?);
            }
            if transfer {
                shared
                    .lock()
                    .map_err(|_| "Backend unavailable")?
                    .files
                    .finish(field(&p, "transferId")?, generation);
            }
            return result;
        }
        _ => {
            return Err(format!("This action ({channel}) is not available in ShellX.").into());
        }
    }
    Ok(Value::Null)
}

/// What the person trusts is kept in the vault, like the sessions themselves.
fn certificate(app: &tauri::AppHandle, host: &str, port: u16) -> Option<String> {
    let shared = app.state::<Shared>();
    let state = lock(&shared).ok()?;
    state.vault.certificate(host, port)
}
fn trust_certificate(
    app: &tauri::AppHandle,
    host: &str,
    port: u16,
    fingerprint: &str,
) -> Result<()> {
    let shared = app.state::<Shared>();
    lock(&shared)?
        .vault
        .trust_certificate(host, port, fingerprint)
}

/// More output than this from one server ends its job with an error.
const BULK_OUTPUT: usize = 4 * 1024 * 1024;
fn bulk_events(app: &tauri::AppHandle) -> bulk::Emit {
    let app = app.clone();
    Arc::new(move |job| {
        let _ = app.emit_to("main", "bulk:job-update", job);
    })
}

/// Runs before the page starts, so its settings are there from the beginning.
/// Without a vault of this version, the person can bring the data of the Electron
/// version along. That data is only read.
fn upgrade(app: &tauri::AppHandle, shared: &Shared) -> Result<Value> {
    let old = app.state::<electron::Electron>().inner().clone();
    if lock(shared)?.vault.exists() || !(old.has_vault() || old.has_plain()) {
        return Ok(Value::Null);
    }
    let accepted = prompt::offer(
        app,
        "upgrade",
        "Continue with your ShellX data?",
        "ShellX found the data of its earlier version on this computer: sessions, saved \
         passwords and keys, AI profiles, settings, snippets and command history.\n\n\
         Choose Yes to bring everything along. Your master password stays the same, and the \
         earlier version keeps its own copy.\n\nChoose No to start with an empty ShellX.",
    );
    if !accepted {
        return Ok(Value::Null);
    }
    let page = old.page_data();
    lock(shared)?.vault.upgrade(old);
    Ok(match page {
        Ok(page) => json!(page),
        Err(error) => {
            prompt::tell(
                app,
                "upgrade-page",
                "Some settings were not copied",
                &format!(
                    "ShellX could not read the settings, snippets and command history of the \
                     earlier version ({error}). Your sessions are not affected."
                ),
            );
            Value::Null
        }
    })
}

fn remove(app: &tauri::AppHandle, id: &str, live: &Arc<AtomicBool>) {
    let shared = app.state::<Shared>();
    if let Ok(mut state) = shared.lock()
        && state
            .sessions
            .get(id)
            .is_some_and(|s| Arc::ptr_eq(live, &s.live))
    {
        state.files.editors.disconnect(id);
        state.sessions.remove(id);
    }
    live.store(false, Ordering::Release);
}
fn main() {
    let mut context = tauri::generate_context!();
    // Each end-to-end test runs beside others and beside a real ShellX.
    if let Some(name) = prompt::fixture().as_deref().and_then(|dir| dir.file_name()) {
        let config = context.config_mut();
        config.identifier = format!("{}.{}", config.identifier, name.to_string_lossy());
        // WebView2 ignores its own variable for this if an administrator runs the test,
        // as on GitHub. The first argument is the default that this replaces.
        if let Ok(port) = std::env::var("SHELLX_TEST_DEBUG_PORT") {
            for window in &mut config.app.windows {
                window.additional_browser_args = Some(format!(
                    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port={port}"
                ));
            }
        }
    }
    tauri::Builder::default()
        // Must stay first. Two copies would overwrite each other's vault, so a
        // second start shows the first window and ends before anything is opened.
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            desktop::show(app)
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![shellx, screen])
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            #[cfg(debug_assertions)]
            let dir = std::env::var_os("SHELLX_NATIVE_FIXTURE_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or(dir);
            std::fs::create_dir_all(&dir)?;
            // The end-to-end test must never see a real vault.
            let electron = match prompt::fixture() {
                Some(dir) => dir.join("electron"),
                None => app.path().config_dir()?.join("shellx"),
            };
            let mut vault = vault::Vault::new(dir.join("shellx.vault"));
            vault.auto_unlock();
            app.manage(electron::Electron::new(electron));
            app.manage(update::Updates::default());
            app.manage(Mutex::new(Backend {
                vault,
                sessions: HashMap::new(),
                bulk: bulk::Jobs::default(),
                files: Default::default(),
            }));
            desktop::tray(app)?;
            desktop::open_window(app)?;
            Ok(())
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => desktop::show(app),
            "exit" => app.exit(0),
            _ => (),
        })
        .on_window_event(|w, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                if let Some(web) = w.get_webview_window("main")
                    && desktop::background(&web).is_ok()
                {
                    api.prevent_close();
                }
            }
            tauri::WindowEvent::Resized(_) => {
                let _ = w.emit(
                    "window:maximized-changed",
                    w.is_maximized().unwrap_or(false),
                );
            }
            _ => (),
        })
        .build(context)
        .expect("Cannot start ShellX")
        .run(|app, event| {
            #[cfg(target_os = "macos")]
            if matches!(event, tauri::RunEvent::Reopen { .. }) {
                desktop::show(app);
            }
            if matches!(event, tauri::RunEvent::ExitRequested { .. })
                && let Ok(mut state) = app.state::<Shared>().lock()
            {
                state.files.clear();
                state.sessions.clear();
                state.vault.lock();
            }
        });
}
