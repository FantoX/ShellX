//! Runs one command on several connected servers, a few at a time.
use crate::{Result, js, terminal::ssh::Output};
use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream};
use serde_json::{Value, json};
use std::{
    ops::RangeInclusive,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::Notify;

/// Connection id, command and time limit.
pub type Run =
    Arc<dyn Fn(String, String, Duration) -> BoxFuture<'static, Result<Output>> + Send + Sync>;
pub type Emit = Arc<dyn Fn(&Value) + Send + Sync>;

/// Finished jobs hold command output, so only the latest ones stay.
const KEEP: usize = 256;

struct Job {
    value: Value,
    cancel: Arc<Notify>,
}
impl Job {
    fn is(&self, status: &str) -> bool {
        self.value["status"] == status
    }
    fn finished(&self) -> bool {
        !self.is("queued") && !self.is("running")
    }
    fn end(&mut self, status: &str, error: Option<&str>) {
        let now = js::millis();
        self.value["status"] = json!(status);
        self.value["endedAt"] = json!(now);
        if let Some(error) = error {
            self.value["error"] = json!(error);
        }
        if let Some(started) = self.value["startedAt"].as_u64() {
            self.value["durationMs"] = json!(now.saturating_sub(started));
        }
    }
}

#[derive(Clone, Default)]
pub struct Jobs(Arc<Mutex<Vec<Job>>>);

struct Batch {
    ids: Vec<String>,
    command: String,
    timeout: Duration,
    concurrency: usize,
    stop: bool,
}

fn whole(p: &Value, key: &str, default: u64, range: RangeInclusive<u64>) -> Result<u64> {
    match &p[key] {
        Value::Null => Ok(default),
        value => value
            .as_u64()
            .filter(|n| range.contains(n))
            .ok_or_else(|| format!("Invalid {key}").into()),
    }
}

fn target(p: &Value) -> Result<Value> {
    let mut clean = json!({});
    for (key, trim, range) in [
        ("connectionId", false, 1..=128),
        ("tabId", false, 1..=128),
        ("sessionId", false, 1..=128),
        ("sessionName", true, 1..=120),
        ("host", true, 1..=253),
        ("username", true, 0..=120),
    ] {
        let text = p[key].as_str().map(|v| if trim { v.trim() } else { v });
        let text = text
            .filter(|v| range.contains(&v.chars().count()))
            .ok_or_else(|| format!("Invalid target {key}"))?;
        clean[key] = json!(text);
    }
    let environment = p["environment"].as_str().unwrap_or_default();
    if !matches!(environment, "dev" | "staging" | "prod" | "custom") {
        return Err("Invalid target environment".into());
    }
    clean["environment"] = json!(environment);
    Ok(clean)
}

impl Jobs {
    fn lock(&self) -> MutexGuard<'_, Vec<Job>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues one job per target and returns them at once.
    pub fn execute(&self, p: &Value, run: Run, emit: Emit) -> Result<Value> {
        let command = p["command"].as_str().unwrap_or_default().trim().to_owned();
        if !(1..=20_000).contains(&command.chars().count()) {
            return Err("Invalid command".into());
        }
        let targets = p["targets"]
            .as_array()
            .filter(|list| (1..=64).contains(&list.len()))
            .ok_or("Choose between 1 and 64 targets")?
            .iter()
            .map(target)
            .collect::<Result<Vec<_>>>()?;
        let timeout = whole(p, "timeoutSeconds", 60, 3..=3600)?;
        let concurrency = whole(p, "concurrency", 3, 1..=16)? as usize;
        let stop = match &p["stopOnError"] {
            Value::Null => true,
            value => value.as_bool().ok_or("Invalid stopOnError")?,
        };
        let batch = uuid::Uuid::new_v4().to_string();
        let queued = js::millis();
        let mut ids = vec![];
        let mut created = vec![];
        let mut jobs = self.lock();
        for target in targets {
            let id = uuid::Uuid::new_v4().to_string();
            let value = json!({"id": id, "batchId": batch, "target": target, "command": command,
                "status": "queued", "stdout": "", "stderr": "", "queuedAt": queued});
            emit(&value);
            created.push(value.clone());
            ids.push(id);
            jobs.push(Job {
                value,
                cancel: Arc::default(),
            });
        }
        let mut extra = jobs.iter().filter(|job| job.finished()).count();
        jobs.retain(|job| {
            let drop = job.finished() && extra > KEEP;
            extra -= usize::from(drop);
            !drop
        });
        drop(jobs);
        let batch = Arc::new(Batch {
            ids,
            command,
            timeout: Duration::from_secs(timeout),
            concurrency,
            stop,
        });
        let all = self.clone();
        tokio::spawn(async move {
            stream::iter(&batch.ids)
                .for_each_concurrent(batch.concurrency, |id| all.run_job(&batch, id, &run, &emit))
                .await;
        });
        Ok(Value::Array(created))
    }

    async fn run_job(&self, batch: &Batch, id: &str, run: &Run, emit: &Emit) {
        let (connection, cancel) = {
            let mut jobs = self.lock();
            let Some(job) = jobs.iter_mut().find(|job| job.value["id"] == id) else {
                return;
            };
            if !job.is("queued") {
                return;
            }
            job.value["status"] = json!("running");
            job.value["startedAt"] = json!(js::millis());
            emit(&job.value);
            let connection = job.value["target"]["connectionId"].as_str();
            (
                connection.unwrap_or_default().to_owned(),
                job.cancel.clone(),
            )
        };
        let result = tokio::select! {
            result = run(connection, batch.command.clone(), batch.timeout).boxed() => result,
            // The one who cancelled has already recorded it.
            () = cancel.notified() => return,
        };
        let mut jobs = self.lock();
        let Some(job) = jobs.iter_mut().find(|job| job.value["id"] == id) else {
            return;
        };
        if !job.is("running") {
            return;
        }
        match result {
            Ok(out) => {
                let code = out.code.unwrap_or(0);
                let stderr = out.stderr();
                let reason = match stderr.trim() {
                    "" => format!("Command exited with code {code}."),
                    text => text.to_owned(),
                };
                job.value["stdout"] = json!(out.stdout());
                job.value["stderr"] = json!(stderr);
                job.value["exitCode"] = json!(code);
                if let Some(signal) = out.signal {
                    job.value["signal"] = json!(signal);
                }
                if code == 0 {
                    job.end("completed", None);
                } else {
                    job.end("error", Some(&reason));
                }
            }
            Err(e) => job.end("error", Some(&e.to_string())),
        }
        let failed = job.is("error");
        emit(&job.value);
        if failed && batch.stop {
            for job in jobs.iter_mut() {
                let id = job.value["id"].as_str().unwrap_or_default();
                if job.is("queued") && batch.ids.iter().any(|other| other == id) {
                    job.end(
                        "cancelled",
                        Some("Skipped because a previous target failed."),
                    );
                    emit(&job.value);
                }
            }
        }
    }

    /// Newest first.
    pub fn list(&self) -> Value {
        let jobs = self.lock();
        let mut list: Vec<Value> = jobs.iter().map(|job| job.value.clone()).collect();
        list.sort_by_key(|job| std::cmp::Reverse(job["queuedAt"].as_u64()));
        Value::Array(list)
    }

    pub fn cancel(&self, id: &str, emit: &Emit) -> bool {
        let mut jobs = self.lock();
        let job = jobs
            .iter_mut()
            .find(|job| job.value["id"] == id && !job.finished());
        if let Some(job) = job {
            job.end("cancelled", Some("Cancelled by user."));
            job.cancel.notify_one();
            emit(&job.value);
            return true;
        }
        false
    }

    /// Stops everything and forgets the output, for a locked vault.
    pub fn clear(&self) {
        for job in self.lock().drain(..) {
            job.cancel.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn request(count: usize, extra: Value) -> Value {
        let targets: Vec<Value> = (0..count)
            .map(|i| {
                json!({"connectionId": format!("c{i}"), "tabId": "t", "sessionId": "s",
                "sessionName": " Web ", "host": "h", "username": "", "environment": "prod"})
            })
            .collect();
        let mut p = json!({"command": " uptime ", "targets": targets});
        for (key, value) in extra.as_object().unwrap() {
            p[key] = value.clone();
        }
        p
    }
    fn quiet() -> Emit {
        Arc::new(|_| ())
    }
    fn code(code: u32) -> Result<Output> {
        Ok(Output {
            code: Some(code),
            stdout: b"out".to_vec(),
            ..Output::default()
        })
    }
    async fn settled(jobs: &Jobs) -> Vec<Value> {
        for _ in 0..200 {
            if jobs.lock().iter().all(Job::finished) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        jobs.lock().iter().map(|job| job.value.clone()).collect()
    }

    #[tokio::test]
    async fn failure_skips_waiting_targets() {
        for stop in [true, false] {
            let jobs = Jobs::default();
            let run: Run = Arc::new(|id, command, _| {
                assert_eq!(command, "uptime");
                async move { code(u32::from(id == "c1")) }.boxed()
            });
            let p = request(4, json!({"concurrency": 1, "stopOnError": stop}));
            let queued = jobs.execute(&p, run, quiet()).unwrap();
            assert_eq!(queued[0]["status"], "queued");
            assert_eq!(queued[0]["target"]["sessionName"], "Web");
            let done = settled(&jobs).await;
            let status: Vec<_> = done
                .iter()
                .map(|job| job["status"].as_str().unwrap())
                .collect();
            let last = if stop { "cancelled" } else { "completed" };
            assert_eq!(status, ["completed", "error", last, last]);
            assert_eq!(done[1]["error"], "Command exited with code 1.");
            assert_eq!(done[0]["stdout"], "out");
            assert!(done[0]["durationMs"].is_u64());
        }
    }

    #[tokio::test]
    async fn runs_a_few_at_a_time() {
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (a, b) = (now.clone(), most.clone());
        let run: Run = Arc::new(move |_, _, _| {
            let (now, most) = (a.clone(), b.clone());
            async move {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                now.fetch_sub(1, Ordering::SeqCst);
                code(0)
            }
            .boxed()
        });
        let jobs = Jobs::default();
        jobs.execute(&request(8, json!({})), run, quiet()).unwrap();
        assert!(
            settled(&jobs)
                .await
                .iter()
                .all(|job| job["status"] == "completed")
        );
        assert_eq!(most.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn cancels_running_and_waiting_jobs() {
        let run: Run = Arc::new(|_, _, _| std::future::pending().boxed());
        let events = Arc::new(Mutex::new(vec![]));
        let seen = events.clone();
        let emit: Emit = Arc::new(move |job| seen.lock().unwrap().push(job["status"].clone()));
        let jobs = Jobs::default();
        let p = request(2, json!({"concurrency": 1}));
        let queued = jobs.execute(&p, run, emit.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(jobs.lock()[0].value["status"], "running");
        for job in queued.as_array().unwrap().iter().rev() {
            let id = job["id"].as_str().unwrap();
            assert!(jobs.cancel(id, &emit));
            assert!(!jobs.cancel(id, &emit));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let expected = ["queued", "queued", "running", "cancelled", "cancelled"];
        assert_eq!(*events.lock().unwrap(), expected);
        assert_eq!(jobs.list()[0]["error"], "Cancelled by user.");
        jobs.clear();
        assert_eq!(jobs.list(), json!([]));
    }

    #[test]
    fn requests_are_limited() {
        let run: Run = Arc::new(|_, _, _| std::future::pending().boxed());
        for p in [
            request(0, json!({})),
            request(65, json!({})),
            request(1, json!({"command": "  "})),
            request(1, json!({"timeoutSeconds": 2})),
            request(1, json!({"concurrency": 17})),
            request(1, json!({"stopOnError": "yes"})),
        ] {
            assert!(Jobs::default().execute(&p, run.clone(), quiet()).is_err());
        }
    }
}
