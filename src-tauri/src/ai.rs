//! AI provider profiles, model lists and chat.
//!
//! Keys are part of the encrypted vault. The page learns only whether one exists.
use crate::{Result, field, js, vault::Vault};
use serde_json::{Value, json};
use shellx_ai_provider as provider;
use shellx_ai_provider_errors as errors;
use std::{collections::BTreeMap, time::Duration};
use tauri::{AppHandle, Emitter};

const LIMIT: usize = 16 * 1024 * 1024;

fn defaults(provider: &str) -> (&'static str, &'static str, &'static str) {
    match provider {
        "openai" => (
            "https://api.openai.com/v1",
            "gpt-4o-mini",
            "choices.0.message.content",
        ),
        "anthropic" => (
            "https://api.anthropic.com",
            "claude-sonnet-4-20250514",
            "content.0.text",
        ),
        "gemini" => (
            "https://generativelanguage.googleapis.com",
            "gemini-2.5-flash",
            "candidates.0.content.parts.0.text",
        ),
        _ => ("http://127.0.0.1:11434", "llama3.1", "message.content"),
    }
}

fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

/// Checks an AI profile and drops unknown fields.
pub fn clean(profile: &Value) -> Result<Value> {
    let mut clean = json!({});
    for (key, limit) in [
        ("id", 512),
        ("name", 120),
        ("baseUrl", 500),
        ("model", 160),
        ("createdAt", 64),
        ("updatedAt", 64),
    ] {
        let text = field(profile, key)?.trim();
        if text.is_empty() || length(text) > limit {
            return Err(format!("Invalid AI profile: {key}").into());
        }
        clean[key] = json!(text);
    }
    match profile["provider"].as_str() {
        Some(name @ ("openai" | "anthropic" | "gemini" | "ollama")) => {
            clean["provider"] = json!(name);
        }
        _ => return Err("Invalid AI provider".into()),
    }
    for (key, range, default) in [
        ("contextLineCount", 10..=500, None),
        ("maxTokens", 128..=64_000, None),
        ("historyTokenLimit", 1024..=128_000, Some(8192)),
    ] {
        let value = profile[key].as_u64().or(default);
        clean[key] = json!(
            value
                .filter(|n| range.contains(n))
                .ok_or_else(|| format!("Invalid AI profile: {key}"))?
        );
    }
    let temperature = profile["temperature"]
        .as_f64()
        .filter(|n| (0.0..=2.0).contains(n));
    temperature.ok_or("Invalid AI profile: temperature")?;
    clean["temperature"] = profile["temperature"].clone();
    for key in ["stream", "agenticMode"] {
        clean[key] = json!(
            profile[key]
                .as_bool()
                .ok_or_else(|| format!("Invalid AI profile: {key}"))?
        );
    }
    for (key, limit) in [
        ("systemPromptPrefix", 8000),
        ("customHeadersJson", 12_000),
        ("customBodyJson", 24_000),
        ("responseTextPath", 240),
    ] {
        match &profile[key] {
            Value::Null => (),
            Value::String(text) if length(text) <= limit => clean[key] = json!(text),
            _ => return Err(format!("Invalid AI profile: {key}").into()),
        }
    }
    Ok(clean)
}

fn stored(vault: &Vault) -> Result<Vec<Value>> {
    Ok(vault.ai()?["profiles"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

fn visible(profiles: &[Value]) -> Value {
    profiles
        .iter()
        .map(|profile| {
            let mut profile = profile.clone();
            let key = profile["apiKey"].take();
            if let Some(map) = profile.as_object_mut() {
                map.remove("apiKey");
            }
            profile["hasApiKey"] = json!(key.is_string());
            profile
        })
        .collect()
}

pub fn list(vault: &mut Vault) -> Result<Value> {
    let profiles = stored(vault)?;
    if !profiles.is_empty() {
        return Ok(visible(&profiles));
    }
    let (base, model, path) = defaults("ollama");
    let now = js::now();
    save(
        vault,
        &json!({"profile":{"id":format!("ai-ollama-{}", js::millis()),"name":"Local Ollama",
            "provider":"ollama","baseUrl":base,"model":model,"contextLineCount":100,"temperature":0.2,
            "maxTokens":2048,"historyTokenLimit":8192,"stream":true,"agenticMode":false,
            "systemPromptPrefix":"","customHeadersJson":"","customBodyJson":"","responseTextPath":path,
            "createdAt":now,"updatedAt":now}}),
    )
}

pub fn save(vault: &mut Vault, p: &Value) -> Result<Value> {
    let mut profile = clean(&p["profile"])?;
    let mut profiles = stored(vault)?;
    let old = profiles.iter().position(|x| x["id"] == profile["id"]);
    // A saved key belongs to one provider address. Sending it to a new address
    // needs the key again, like a changed server needs its password again.
    if let Some(old) = old.map(|i| &profiles[i])
        && old["apiKey"].is_string()
        && origin(old) == origin(&profile)
    {
        profile["apiKey"] = old["apiKey"].clone();
    }
    match &p["apiKey"] {
        Value::Null => (),
        Value::String(key) if key.len() <= 16_384 => {
            if !key.trim().is_empty() {
                profile["apiKey"] = json!(key.trim());
            }
        }
        _ => return Err("Invalid API key".into()),
    }
    match old {
        Some(i) => profiles[i] = profile,
        None => profiles.insert(0, profile),
    }
    vault.set_ai(json!({ "profiles": profiles }))?;
    Ok(visible(&profiles))
}

fn origin(profile: &Value) -> Option<(String, String)> {
    let url = tauri::Url::parse(profile["baseUrl"].as_str()?).ok()?;
    Some((
        profile["provider"].as_str()?.into(),
        url.origin().ascii_serialization(),
    ))
}

pub fn remove(vault: &mut Vault, id: &str) -> Result<Value> {
    let mut profiles = stored(vault)?;
    profiles.retain(|p| p["id"] != id);
    vault.set_ai(json!({ "profiles": profiles }))?;
    Ok(visible(&profiles))
}

/// Returns a copy that still holds the key. It must not reach the page.
pub fn profile(vault: &Vault, id: &str) -> Result<Value> {
    stored(vault)?
        .into_iter()
        .find(|p| p["id"] == id)
        .ok_or_else(|| "AI profile not found.".into())
}

fn overrides(raw: &Value) -> Result<Value> {
    let raw = raw.as_str().unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str::<Value>(raw)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| "Advanced JSON configuration must be a JSON object.".into())
}
fn header_overrides(profile: &Value) -> Result<Value> {
    let mut headers = overrides(&profile["customHeadersJson"])?;
    if let Some(map) = headers.as_object_mut() {
        map.retain(|_, value| value.is_string());
    }
    Ok(headers)
}

/// Provider keys travel in ordinary headers, so a redirect may only stay on the
/// same host and must not drop encryption.
fn client() -> Result<reqwest::Client> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        let same = attempt.previous().first().is_some_and(|first| {
            first.host_str() == attempt.url().host_str()
                && (first.scheme() == attempt.url().scheme() || attempt.url().scheme() == "https")
        });
        if same && attempt.previous().len() < 5 {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    Ok(reqwest::Client::builder()
        .redirect(policy)
        .no_proxy()
        .connect_timeout(Duration::from_secs(30))
        .build()?)
}

struct Call<'a> {
    profile: &'a Value,
    purpose: &'a str,
}
impl Call<'_> {
    async fn send(
        &self,
        url: &str,
        headers: &Value,
        body: Option<&Value>,
    ) -> Result<reqwest::Response> {
        let client = client()?;
        let mut request = match body {
            Some(body) => client.post(url).body(serde_json::to_vec(body)?),
            None => client.get(url),
        };
        // Later entries replace earlier ones whatever their case, as in fetch.
        let mut merged = BTreeMap::new();
        for (name, value) in headers.as_object().into_iter().flatten() {
            merged.insert(name.to_ascii_lowercase(), value.as_str().unwrap_or(""));
        }
        for (name, value) in merged {
            request = request.header(name, value);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(e) => return Err(self.network(&e).into()),
        };
        if response.status().is_success() {
            return Ok(response);
        }
        let status = response.status().as_u16();
        let body = read(response, 64 * 1024, true).await.unwrap_or_default();
        let message = errors::format_http_error_message(
            &self.profile["provider"],
            &json!(self.purpose),
            &json!(status),
            &json!(String::from_utf8_lossy(&body)),
        );
        Err(text(message)?.into())
    }
    fn network(&self, error: &reqwest::Error) -> String {
        // The shared formatter recognises Node's name for a refused connection.
        let code = if error.is_connect() && refused(error) {
            "ECONNREFUSED"
        } else {
            ""
        };
        let mut cause: &dyn std::error::Error = error;
        while let Some(next) = cause.source() {
            cause = next;
        }
        let cause = if error.is_timeout() {
            "the request timed out".into()
        } else {
            cause.to_string()
        };
        text(errors::format_network_error_message(
            &self.profile["provider"],
            &self.profile["baseUrl"],
            &json!(self.purpose),
            &json!(cause),
            &json!(code),
        ))
        .unwrap_or(cause)
    }
}

fn refused(error: &reqwest::Error) -> bool {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = next {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
        {
            return true;
        }
        next = error.source();
    }
    false
}

fn text(value: std::result::Result<Value, String>) -> Result<String> {
    Ok(js::plain(value.map_err(js::error)?)
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

async fn read(mut response: reqwest::Response, limit: usize, cut: bool) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    while let Some(chunk) = response.chunk().await? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > limit {
            if cut {
                bytes.truncate(limit);
                break;
            }
            return Err("AI response is too large".into());
        }
    }
    Ok(bytes)
}

fn api_key<'a>(profile: &'a Value, message: &str) -> Result<&'a Value> {
    if profile["provider"] != "ollama" && !profile["apiKey"].is_string() {
        return Err(message.into());
    }
    Ok(&profile["apiKey"])
}

pub async fn models(mut profile: Value, transient: Option<&str>) -> Result<Value> {
    if let Some(key) = transient.map(str::trim).filter(|k| !k.is_empty()) {
        profile["apiKey"] = json!(key);
    }
    let key = api_key(
        &profile,
        "API key is required to list models for this provider.",
    )?
    .as_str()
    .unwrap_or("");
    let base = text(provider::trim_trailing_slash(&profile["baseUrl"]))?;
    let kind = profile["provider"].as_str().unwrap_or("");
    let (path, mut headers, list) = match kind {
        "openai" => (
            "/models",
            json!({"Authorization": format!("Bearer {key}")}),
            "data",
        ),
        "anthropic" => (
            "/v1/models",
            json!({"x-api-key": key, "anthropic-version": "2023-06-01"}),
            "data",
        ),
        "gemini" => ("/v1beta/models", json!({"x-goog-api-key": key}), "models"),
        _ => ("/api/tags", json!({}), "models"),
    };
    if let Value::Object(custom) = header_overrides(&profile)? {
        for (name, value) in custom {
            headers[name] = value;
        }
    }
    let call = Call {
        profile: &profile,
        purpose: "model listing",
    };
    let response = call.send(&format!("{base}{path}"), &headers, None).await?;
    let data: Value = serde_json::from_slice(&read(response, LIMIT, false).await?)
        .map_err(|_| "The AI provider returned an unreadable model list.")?;
    Ok(data[list]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let (id, name) = match kind {
                "openai" => (&item["id"], &item["owned_by"]),
                "anthropic" => (&item["id"], &item["display_name"]),
                "gemini" => (&item["name"], &item["displayName"]),
                _ => (&item["name"], &item["details"]["family"]),
            };
            let id = id.as_str()?;
            let id = if kind == "gemini" {
                id.strip_prefix("models/").unwrap_or(id)
            } else {
                id
            };
            let mut model = json!({ "id": id });
            if name.is_string() {
                model["name"] = name.clone();
            }
            Some(model)
        })
        .collect())
}

/// Checks a chat request from the page.
pub fn check_chat(p: &Value) -> Result<()> {
    field(p, "requestId")?;
    field(p, "profileId")?;
    let messages = p["messages"]
        .as_array()
        .filter(|m| (1..=40).contains(&m.len()))
        .ok_or("Invalid AI messages")?;
    for message in messages {
        if !matches!(message["role"].as_str(), Some("user" | "assistant"))
            || !message["content"]
                .as_str()
                .is_some_and(|c| !c.is_empty() && length(c) <= 50_000)
        {
            return Err("Invalid AI message".into());
        }
    }
    let context = &p["terminalContext"];
    let lines = context["lines"].as_array().filter(|l| l.len() <= 500);
    if !lines.is_some_and(|l| {
        l.iter()
            .all(|l| l.as_str().is_some_and(|l| length(l) <= 4000))
    }) || !matches!(context["maxLines"].as_u64(), Some(10..=500))
        || ["tabTitle", "sessionName", "host", "username", "status"]
            .iter()
            .any(|key| !(context[*key].is_null() || context[*key].is_string()))
    {
        return Err("Invalid terminal context".into());
    }
    Ok(())
}

pub async fn chat(app: &AppHandle, profile: Value, p: &Value) -> Result<Value> {
    let emit = |mut event: Value| {
        event["requestId"] = p["requestId"].clone();
        let _ = app.emit_to("main", "ai:stream", event);
    };
    let content = converse(&profile, p, &emit).await?;
    Ok(
        json!({"requestId": p["requestId"], "provider": profile["provider"], "model": profile["model"],
        "content": content}),
    )
}

async fn converse(profile: &Value, p: &Value, emit: &impl Fn(Value)) -> Result<String> {
    let key = api_key(profile, "API key is required for the selected AI profile.")?;
    let key = if key.is_string() {
        key.clone()
    } else {
        js::undefined()
    };
    let mut visible = profile.clone();
    if let Some(map) = visible.as_object_mut() {
        map.remove("apiKey");
    }
    // Absent optional fields are `undefined` to the shared code, never null.
    let mut context = p["terminalContext"].clone();
    if let Some(map) = context.as_object_mut() {
        map.retain(|_, value| !value.is_null());
    }
    let messages = provider::with_terminal_context(&p["messages"], &context).map_err(js::error)?;
    let system = provider::build_system_prompt(&visible).map_err(js::error)?;
    let payload = js::plain(
        provider::build_provider_payload(
            &visible,
            &key,
            &system,
            &messages,
            &header_overrides(profile)?,
            &overrides(&profile["customBodyJson"])?,
        )
        .map_err(js::error)?,
    );
    let call = Call {
        profile,
        purpose: payload["purpose"].as_str().unwrap_or("chat"),
    };
    let url = payload["url"].as_str().ok_or("Invalid AI address")?;
    let response = call
        .send(url, &payload["headers"], Some(&payload["body"]))
        .await?;
    if profile["stream"] == true {
        let result = stream(&call, response, emit).await;
        emit(match &result {
            Ok(_) => json!({"done": true}),
            Err(e) => json!({"error": e.to_string(), "done": true}),
        });
        return result;
    }
    let data: Value = serde_json::from_slice(&read(response, LIMIT, false).await?)
        .map_err(|_| "The AI provider returned an unreadable response.")?;
    let path = match profile["responseTextPath"].as_str().map(str::trim) {
        Some(path) if !path.is_empty() => path,
        _ => defaults(profile["provider"].as_str().unwrap_or("")).2,
    };
    let content = js::plain(provider::get_path(&data, &json!(path)).map_err(js::error)?);
    match content {
        Value::String(content) => Ok(content),
        _ => Err(format!("AI response did not contain text at path \"{path}\".").into()),
    }
}

async fn stream(
    call: &Call<'_>,
    mut response: reqwest::Response,
    emit: &impl Fn(Value),
) -> Result<String> {
    let mut full = String::new();
    let mut buffer = Vec::new();
    let mut received = 0;
    loop {
        let chunk = response.chunk().await.map_err(|e| call.network(&e))?;
        let last = chunk.is_none();
        if let Some(chunk) = chunk {
            received += chunk.len();
            buffer.extend_from_slice(&chunk);
        }
        if received > LIMIT {
            return Err("AI response is too large".into());
        }
        let mut start = 0;
        while let Some(end) = next_line(&buffer, start, last) {
            let line = String::from_utf8_lossy(&buffer[start..end]);
            let delta = text(provider::parse_stream_line(
                &call.profile["provider"],
                &json!(line.trim_end_matches(['\r', '\n'])),
            ))?;
            if !delta.is_empty() {
                full.push_str(&delta);
                emit(json!({ "delta": delta }));
            }
            start = end;
        }
        buffer.drain(..start);
        if last {
            return Ok(full);
        }
    }
}

/// End of the next complete line, or of the remaining text after the last chunk.
fn next_line(buffer: &[u8], start: usize, last: bool) -> Option<usize> {
    match buffer[start..].iter().position(|b| *b == b'\n') {
        Some(at) => Some(start + at + 1),
        None => (last && start < buffer.len()).then_some(buffer.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn open_vault(dir: &std::path::Path) -> Vault {
        let mut vault = Vault::new(dir.join("v"));
        vault.setup(Some("ExampleOnly!123"), true).unwrap();
        vault
    }

    /// Answers one request and returns what the client sent.
    async fn serve(answer: &'static [&'static str]) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![];
            let mut bytes = [0; 4096];
            loop {
                let n = socket.read(&mut bytes).await.unwrap();
                request.extend_from_slice(&bytes[..n]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(|n| n.parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= length {
                        break;
                    }
                }
            }
            for part in answer {
                socket.write_all(part.as_bytes()).await.unwrap();
                socket.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            String::from_utf8(request).unwrap()
        });
        (base, task)
    }

    fn profile_for(vault: &mut Vault, base: &str, provider: &str, stream: bool) -> Value {
        let saved = save(
            vault,
            &json!({"profile":{"id":"p","name":"P","provider":provider,"baseUrl":base,"model":"m",
                "contextLineCount":50,"temperature":0.5,"maxTokens":256,"stream":stream,"agenticMode":false,
                "customHeadersJson":"{\"X-Test\":\"yes\"}","createdAt":"a","updatedAt":"a"},"apiKey":" canary "}),
        )
        .unwrap();
        assert!(!saved.to_string().contains("canary"));
        assert_eq!(saved[0]["hasApiKey"], true);
        profile(vault, "p").unwrap()
    }
    fn request() -> Value {
        json!({"requestId":"r","profileId":"p","messages":[{"role":"user","content":"hi"}],
            "terminalContext":{"lines":["$ ls"],"maxLines":50}})
    }

    #[test]
    fn default_profile_and_key_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = open_vault(dir.path());
        let first = list(&mut vault).unwrap();
        assert_eq!(first[0]["name"], "Local Ollama");
        assert_eq!(first[0]["hasApiKey"], false);
        assert_eq!(list(&mut vault).unwrap(), first);
        let mut changed = profile_for(&mut vault, "https://one.invalid/v1", "openai", true);
        changed.as_object_mut().unwrap().remove("apiKey");
        changed["baseUrl"] = json!("https://one.invalid/v2");
        assert_eq!(
            save(&mut vault, &json!({"profile":changed})).unwrap()[0]["hasApiKey"],
            true
        );
        // A key must not follow the profile to a different address.
        changed["baseUrl"] = json!("https://two.invalid/v1");
        assert_eq!(
            save(&mut vault, &json!({"profile":changed})).unwrap()[0]["hasApiKey"],
            false
        );
        changed["temperature"] = json!(3);
        assert!(save(&mut vault, &json!({"profile":changed})).is_err());
        assert_eq!(
            remove(&mut vault, "p").unwrap().as_array().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn streams_split_events() {
        let (base, server) = serve(&[
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"con",
            "tent\":\"Hel\"}}]}\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo \\u20ac\"}}]}\n\n",
            "data: [DONE]\n",
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        let profile = profile_for(&mut open_vault(dir.path()), &base, "openai", true);
        let events = Mutex::new(vec![]);
        let text = converse(&profile, &request(), &|e| events.lock().unwrap().push(e))
            .await
            .unwrap();
        assert_eq!(text, "Hello \u{20ac}");
        assert_eq!(
            *events.lock().unwrap(),
            [
                json!({"delta":"Hel"}),
                json!({"delta":"lo \u{20ac}"}),
                json!({"done":true})
            ]
        );
        let sent = server.await.unwrap();
        assert!(sent.starts_with("POST /chat/completions "));
        let lower = sent.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer canary") && lower.contains("x-test: yes"));
        assert!(sent.contains("<terminal_context>") && sent.contains("$ ls"));
    }

    #[tokio::test]
    async fn complete_answers_models_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = open_vault(dir.path());
        let (base, server) = serve(&[
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"content\":[{\"text\":\"done\"}]}",
        ])
        .await;
        let profile = profile_for(&mut vault, &base, "anthropic", false);
        assert_eq!(
            converse(&profile, &request(), &|_| ()).await.unwrap(),
            "done"
        );
        assert!(
            server
                .await
                .unwrap()
                .to_ascii_lowercase()
                .contains("x-api-key: canary")
        );

        let (base, _server) = serve(&["HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"models\":[{\"name\":\"models/g\",\"displayName\":\"G\"}]}"]).await;
        let profile = profile_for(&mut vault, &base, "gemini", false);
        assert_eq!(
            models(profile, None).await.unwrap(),
            json!([{"id":"g","name":"G"}])
        );

        let (base, _server) =
            serve(&["HTTP/1.1 401 No\r\nConnection: close\r\n\r\nbad   key"]).await;
        let profile = profile_for(&mut vault, &base, "openai", false);
        let error = converse(&profile, &request(), &|_| ())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("HTTP 401") && error.contains("bad key"),
            "{error}"
        );

        // A redirect to another host must not receive the key.
        let (base, _server) = serve(&[
            "HTTP/1.1 302 Found\r\nLocation: http://localhost:9/x\r\nConnection: close\r\n\r\n",
        ])
        .await;
        let profile = profile_for(&mut vault, &base, "openai", false);
        let error = models(profile, None).await.unwrap_err().to_string();
        assert!(error.contains("HTTP 302"), "{error}");
    }

    #[tokio::test]
    async fn unreachable_ollama_explains_what_to_do() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        drop(listener);
        let dir = tempfile::tempdir().unwrap();
        let profile = profile_for(&mut open_vault(dir.path()), &base, "ollama", false);
        let error = models(profile, None).await.unwrap_err().to_string();
        assert!(error.contains("Ollama is not reachable at"), "{error}");
    }

    #[test]
    fn chat_requests_are_checked() {
        check_chat(&request()).unwrap();
        for (key, value) in [
            ("messages", json!([])),
            ("messages", json!([{"role":"system","content":"x"}])),
            ("terminalContext", json!({"lines":["x"],"maxLines":5})),
            ("terminalContext", json!({"lines":[1],"maxLines":50})),
            ("requestId", json!("")),
        ] {
            let mut bad = request();
            bad[key] = value;
            assert!(check_chat(&bad).is_err());
        }
    }
}
