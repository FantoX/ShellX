//! Copies straight from one server to the other when they can reach each other.
//!
//! The source server signs in to the destination with trust it already has, or
//! with a key made for this one copy. That key may only write the staged path,
//! and is removed afterwards. Everything lands in the staged path and is compared
//! with the source before the relay code publishes it, so a failed attempt falls
//! back to the relay without a trace.
use super::{Item, Job};
use crate::{
    Result, js,
    remote::{self, Access},
    terminal::ssh::{self, Handle, Output},
};
use futures_util::future::join_all;
use serde_json::json;
use shellx_direct_transfer as commands;
use std::{
    collections::HashMap,
    sync::atomic::AtomicU8,
    time::{Duration, Instant},
};

const OUTPUT: usize = 1024 * 1024;
const POLL: Duration = Duration::from_millis(500);
/// Copies have no time limit of their own. They end when the connection does.
const NO_LIMIT: Duration = Duration::from_secs(7 * 24 * 3600);

struct Workspace {
    directory: String,
    key: String,
    public: String,
}

async fn run(session: &Handle, command: &str, seconds: u64, message: &str) -> Result<Output> {
    let limit = Duration::from_secs(seconds);
    ssh::exec(session, command, None, OUTPUT, limit, message).await
}
fn succeeded(out: &Output) -> bool {
    out.code == Some(0) && out.signal.is_none()
}
fn describe(out: &Output) -> Result<String> {
    commands::describe_direct_transfer_failure(Some(
        &json!({"code": out.code, "stderr": out.stderr()}),
    ))
    .map_err(js::error)
}

/// Exit code 2 means that the server has no tool to find out.
async fn reachable(session: &Handle, host: &str, port: u64) -> bool {
    let command = [
        format!("host={}", commands::shell_quote(host)),
        format!("port={port}"),
        "if command -v nc >/dev/null 2>&1; then nc -z -w 3 \"$host\" \"$port\" >/dev/null 2>&1; exit $?; fi".into(),
        "if command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then timeout 3 bash -lc 'cat < /dev/null > /dev/tcp/$1/$2' _ \"$host\" \"$port\" >/dev/null 2>&1 && exit 0; exit 1; fi".into(),
        "exit 2".into(),
    ]
    .join("\n");
    run(session, &command, 5, "Timed out")
        .await
        .is_ok_and(|out| matches!(out.code, Some(0 | 2)))
}

/// Replaces the option that trusts whatever answers first.
fn pin_host_key(command: &str, known_hosts: Option<&str>) -> Result<String> {
    const ACCEPT: &str = "-oStrictHostKeyChecking=accept-new";
    if command.matches(ACCEPT).count() != 1 {
        return Err("The direct transfer command has an unexpected form".into());
    }
    let mut strict = "-oStrictHostKeyChecking=yes".to_owned();
    if let Some(path) = known_hosts {
        strict.push_str(" -oUserKnownHostsFile=");
        strict.push_str(&commands::shell_quote(path));
    }
    Ok(command.replace(ACCEPT, &strict))
}

fn known_hosts(hosts: &[String], port: u64, key: &str) -> String {
    let lines: Vec<String> = hosts
        .iter()
        .map(|host| match port {
            22 => format!("{host} {key}"),
            _ => format!("[{host}]:{port} {key}"),
        })
        .map(|line| commands::shell_quote(&line))
        .collect();
    lines.join(" ")
}

impl Job {
    /// Stops waiting as soon as the person cancels or a session ends.
    async fn unless_cancelled<T>(
        &self,
        flag: &AtomicU8,
        work: impl Future<Output = T>,
    ) -> Result<T> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return Ok(result),
                () = tokio::time::sleep(Duration::from_millis(100)) => self.check(flag)?,
            }
        }
    }
    fn route(&mut self, mode: &'static str, phase: &str, message: &str) {
        self.mode = mode;
        self.message = message.into();
        self.event("progress", phase, None);
    }
    fn fall_back(&mut self, message: &str, reason: Option<String>) {
        self.reason = reason;
        self.files = 0;
        self.done = 0;
        self.start = Instant::now();
        self.route("relay", "fallback", message);
    }

    /// Fills `stage` and returns which items still need their metadata set, or
    /// nothing when the relay has to do the copy.
    pub(super) async fn direct(
        &mut self,
        src: &Access,
        dst: &Access,
        stage: &str,
        items: &[Item],
        flag: &AtomicU8,
    ) -> Result<Option<Vec<usize>>> {
        let keeps = |key: &str| self.p[key] == true;
        let skip = if self.p["preferDirect"] == false {
            Some("Secure relay selected.")
        } else if self.links {
            Some("Symlinks use the secure relay path.")
        } else if self.is_dir && !(keeps("preservePermissions") && keeps("preserveTimestamps")) {
            Some("This directory transfer uses secure relay to honor metadata settings.")
        } else {
            None
        };
        if let Some(message) = skip {
            self.fall_back(message, None);
            return Ok(None);
        }
        let (Access::Sftp(_), Access::Sftp(_)) = (src, dst) else {
            return Ok(None);
        };
        let (Some(from), Some(to)) = (
            self.source.link.ssh.get().cloned(),
            self.destination.link.ssh.get().cloned(),
        ) else {
            return Ok(None);
        };
        self.route(
            "direct",
            "probing",
            "Checking for a direct server-to-server path.",
        );
        let result = self.attempt(&from, &to, dst, stage, items, flag).await;
        let reason = match result {
            Ok(Ok(items)) => {
                self.done = self.total;
                self.files = self.count;
                self.message = "Completed over the direct server-to-server path.".into();
                return Ok(Some(items));
            }
            Ok(Err(reason)) => reason,
            Err(e) => e.to_string(),
        };
        self.discard(&to, stage).await;
        // Cancelling ends the whole transfer. Anything else leaves it to the relay.
        self.check(flag)?;
        self.fall_back(
            "Direct path unavailable. Using secure desktop relay.",
            Some(reason),
        );
        Ok(None)
    }

    /// Removes the staged copy. Its name was made up for this transfer.
    pub(super) async fn discard(&self, to: &Handle, stage: &str) {
        let command = format!("rm -rf -- {}", commands::shell_quote(stage));
        let _ = run(to, &command, 30, "Timed out").await;
    }

    async fn attempt(
        &mut self,
        from: &Handle,
        to: &Handle,
        dst: &Access,
        stage: &str,
        items: &[Item],
        flag: &AtomicU8,
    ) -> Result<std::result::Result<Vec<usize>, String>> {
        let profile = self.destination.profile.clone();
        let port = profile["port"].as_u64().unwrap_or(22);
        if profile["username"]
            .as_str()
            .is_none_or(|name| name.trim().is_empty())
        {
            return Ok(Err("The destination has no saved username.".into()));
        }
        let discovery = commands::build_direct_host_discovery_command();
        let found = self
            .unless_cancelled(flag, run(to, discovery, 5, "Timed out"))
            .await?;
        let found: Vec<String> = match found {
            Ok(out) if succeeded(&out) => out.stdout().split_whitespace().map(Into::into).collect(),
            _ => vec![],
        };
        let hosts =
            commands::build_direct_host_candidates(&profile, &json!(found)).map_err(js::error)?;
        let probes = join_all(hosts.iter().map(|host| reachable(from, host, port)));
        let answers = self.unless_cancelled(flag, probes).await?;
        let hosts: Vec<String> = hosts
            .into_iter()
            .zip(answers)
            .filter_map(|(host, open)| open.then_some(host))
            .collect();
        if hosts.is_empty() {
            return Ok(Err(
                "The destination SSH service is not reachable from the source server.".into(),
            ));
        }

        // Created here so that it is private from the start, which also shows
        // whether the shell sees the same folders as SFTP. A server can differ.
        let private = self.p["preservePermissions"] == true;
        if self.is_dir {
            dst.create_dir(stage).await?;
        } else {
            dst.create_file(stage).await?;
        }
        if private {
            let mode = if self.is_dir { 0o700 } else { 0o600 };
            dst.set_attributes(stage, remote::mode(mode)).await?;
        }
        let test = format!("test -e {}", commands::shell_quote(stage));
        if !succeeded(&run(to, &test, 10, "Timed out while checking the destination.").await?) {
            dst_remove(dst, stage, self.is_dir).await;
            return Ok(Err(
                "File access and the shell use different folders on the destination.".into(),
            ));
        }

        let mut reason = String::new();
        for host in &hosts {
            let message = format!("Using existing server trust via {host}.");
            match self
                .copy_via(from, dst, host, stage, None, items, &message, flag)
                .await?
            {
                Ok(items) => return Ok(Ok(items)),
                Err(e) => reason = e,
            }
        }
        let Some(key) = self.destination.link.host_key.get().cloned() else {
            return Ok(Err(reason));
        };
        self.route(
            "direct",
            "authorizing",
            "Creating restricted one-time trust for Direct LAN transfer.",
        );
        let marker = commands::create_direct_transfer_marker(&uuid::Uuid::new_v4().to_string());
        let command = commands::build_direct_workspace_command(&marker);
        let out = run(
            from,
            &command,
            12,
            "Timed out while preparing one-time direct-transfer credentials.",
        )
        .await?;
        if !succeeded(&out) {
            return Ok(Err(describe(&out)?));
        }
        let parsed = commands::parse_direct_workspace_output(&out.stdout()).map_err(js::error)?;
        let text = |key: &str| parsed[key].as_str().unwrap_or_default().to_owned();
        let workspace = Workspace {
            directory: text("directory"),
            key: text("privateKeyPath"),
            public: text("publicKey"),
        };
        let result = self
            .with_one_time_key(
                from, to, dst, stage, &workspace, &marker, &hosts, &key, items, flag,
            )
            .await;
        // Always, also after an error or when the person cancelled.
        self.route(
            "direct",
            "finalizing",
            "Removing one-time direct-transfer authorization.",
        );
        let revoke = commands::build_remove_authorization_command(&marker);
        let clean =
            commands::build_cleanup_workspace_command(&workspace.directory).map_err(js::error)?;
        let _ = tokio::join!(
            run(to, &revoke, 8, "Direct-transfer cleanup timed out."),
            run(from, &clean, 8, "Direct-transfer cleanup timed out.")
        );
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn with_one_time_key(
        &mut self,
        from: &Handle,
        to: &Handle,
        dst: &Access,
        stage: &str,
        workspace: &Workspace,
        marker: &str,
        hosts: &[String],
        key: &str,
        items: &[Item],
        flag: &AtomicU8,
    ) -> Result<std::result::Result<Vec<usize>, String>> {
        self.check(flag)?;
        let file = format!("{}/known_hosts", workspace.directory);
        let port = self.destination.profile["port"].as_u64().unwrap_or(22);
        let save = format!(
            "umask 077; printf '%s\\n' {} > {}",
            known_hosts(hosts, port, key),
            commands::shell_quote(&file)
        );
        if !succeeded(&run(from, &save, 10, "Timed out while saving the server key.").await?) {
            return Ok(Err(
                "The source server could not prepare the transfer.".into()
            ));
        }
        let kind = self.kind();
        let forced = commands::build_direct_destination_command(kind, stage).map_err(js::error)?;
        let authorization =
            commands::build_restricted_authorization(&workspace.public, marker, &forced)
                .map_err(js::error)?;
        let install = commands::build_install_authorization_command(&authorization, marker);
        let out = run(
            to,
            &install,
            10,
            "Timed out while installing one-time direct-transfer authorization.",
        )
        .await?;
        if !succeeded(&out) {
            return Ok(Err(
                "The destination server does not allow temporary direct-transfer authorization."
                    .into(),
            ));
        }
        let mut reason = String::new();
        for host in hosts {
            let message = format!("Direct LAN transfer via {host}.");
            let identity = Some((workspace.key.as_str(), file.as_str()));
            match self
                .copy_via(from, dst, host, stage, identity, items, &message, flag)
                .await?
            {
                Ok(items) => return Ok(Ok(items)),
                Err(e) => reason = e,
            }
        }
        Ok(Err(reason))
    }

    #[allow(clippy::too_many_arguments)]
    async fn copy_via(
        &mut self,
        from: &Handle,
        dst: &Access,
        host: &str,
        stage: &str,
        identity: Option<(&str, &str)>,
        items: &[Item],
        message: &str,
        flag: &AtomicU8,
    ) -> Result<std::result::Result<Vec<usize>, String>> {
        self.check(flag)?;
        self.done = 0;
        self.start = Instant::now();
        self.route("direct", "transferring", message);
        let mut profile = self.destination.profile.clone();
        profile["host"] = json!(host);
        let command = commands::build_direct_transfer_command(
            &profile,
            &json!({"sourcePath": self.path}),
            self.kind(),
            stage,
            identity.map(|(key, _)| key),
        )
        .map_err(js::error)?;
        let command = pin_host_key(&command, identity.map(|(_, known)| known))?;
        let work = ssh::exec(from, &command, None, OUTPUT, NO_LIMIT, "Timed out");
        tokio::pin!(work);
        let mut poll = tokio::time::interval(POLL);
        poll.tick().await;
        let out = loop {
            tokio::select! {
                out = &mut work => match out {
                    Ok(out) => break out,
                    Err(e) => return Ok(Err(e.to_string())),
                },
                _ = poll.tick() => {
                    self.check(flag)?;
                    if !self.is_dir
                        && let Ok(Some(attrs)) = dst.lstat(stage).await
                    {
                        self.done = attrs.size.unwrap_or(0).min(self.total);
                        self.event("progress", "transferring", None);
                    }
                }
            }
        };
        if !succeeded(&out) {
            return Ok(Err(describe(&out)?));
        }
        // A failed read on the source does not reach the exit code of the pipe.
        match self.compare(dst, stage, items, flag).await? {
            Some(items) => Ok(Ok(items)),
            None => Ok(Err("Direct transfer verification failed.".into())),
        }
    }

    /// Returns the items whose metadata differs, or nothing when content is
    /// missing, extra or of another size.
    async fn compare(
        &self,
        dst: &Access,
        stage: &str,
        items: &[Item],
        flag: &AtomicU8,
    ) -> Result<Option<Vec<usize>>> {
        let mut found = HashMap::new();
        if let Some(attrs) = dst.lstat(stage).await? {
            found.insert(String::new(), attrs);
        }
        for item in items.iter().filter(|item| item.dir) {
            self.check(flag)?;
            for entry in dst.read_dir(&format!("{stage}{}", item.suffix)).await? {
                if !matches!(entry.name.as_str(), "." | "..") {
                    found.insert(format!("{}/{}", item.suffix, entry.name), entry.attrs);
                }
            }
        }
        if found.len() != items.len() {
            return Ok(None);
        }
        let mut differing = vec![];
        for (index, item) in items.iter().enumerate() {
            let Some(copy) = found.get(&item.suffix) else {
                return Ok(None);
            };
            let bits = |mode: Option<u32>| mode.unwrap_or_default();
            let (old, new) = (bits(item.attrs.permissions), bits(copy.permissions));
            if old & 0o170000 != new & 0o170000 || (!item.dir && item.attrs.size != copy.size) {
                return Ok(None);
            }
            if old & 0o777 != new & 0o777 || item.attrs.mtime != copy.mtime {
                differing.push(index);
            }
        }
        Ok(Some(differing))
    }

    fn kind(&self) -> &'static str {
        if self.is_dir { "directory" } else { "file" }
    }
}

async fn dst_remove(dst: &Access, stage: &str, dir: bool) {
    let _ = if dir {
        dst.remove_dir(stage).await
    } else {
        dst.remove_file(stage).await
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_host_keys_are_never_accepted() {
        let profile = json!({"host": "10.0.0.2", "port": 2222, "username": "me"});
        let request = json!({"sourcePath": "/a"});
        for (kind, identity) in [("file", None), ("directory", Some("/tmp/w/id_ed25519"))] {
            let command =
                commands::build_direct_transfer_command(&profile, &request, kind, "/b", identity)
                    .unwrap();
            let pinned = pin_host_key(&command, identity.map(|_| "/tmp/w's/known_hosts")).unwrap();
            assert!(!pinned.contains("accept-new"));
            assert!(pinned.contains("-oStrictHostKeyChecking=yes"));
            assert_eq!(
                pinned.contains(r"-oUserKnownHostsFile='/tmp/w'\''s/known_hosts'"),
                identity.is_some()
            );
        }
        assert!(pin_host_key("ssh host", None).is_err());
    }
    #[test]
    fn known_hosts_lines_name_the_port() {
        let hosts = ["10.0.0.2".to_owned(), "fd00::1".to_owned()];
        assert_eq!(
            known_hosts(&hosts, 22, "ssh-ed25519 AAAA"),
            "'10.0.0.2 ssh-ed25519 AAAA' 'fd00::1 ssh-ed25519 AAAA'"
        );
        assert_eq!(
            known_hosts(&hosts[..1], 2222, "k v"),
            "'[10.0.0.2]:2222 k v'"
        );
    }
    #[test]
    fn failures_are_explained() {
        let out = |code, stderr: &str| Output {
            code,
            stderr: stderr.into(),
            ..Output::default()
        };
        assert!(
            describe(&out(Some(127), ""))
                .unwrap()
                .contains("unavailable")
        );
        assert!(
            describe(&out(Some(255), "Permission denied (publickey)"))
                .unwrap()
                .contains("rejected")
        );
        assert!(!succeeded(&out(None, "")));
    }
}
