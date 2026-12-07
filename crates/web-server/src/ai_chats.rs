//! Saved AI Chat conversations, one owner-only file each in `~/.slurp/ai-chats/`.
//!
//! Conversations can quote captured requests, so they stay on this machine and are never
//! part of a workspace export.
use axum::{extract::{Extension, Path}, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

type Failure = (StatusCode, Json<Value>);

fn fail(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({ "error": message.into() })))
}

/// Oldest chats beyond this are removed when a new one is saved.
const MAX_CHATS: usize = 200;
const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Chat {
    pub id: String,
    pub title: String,
    /// RFC 3339; set by the server on every save.
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub provider: Option<String>,
    /// The conversation as the UI sends it to `/api/ai/chat`.
    pub messages: Vec<Value>,
    /// Scan proposal cards, by tool call id.
    #[serde(default)]
    pub proposals: Value,
}

#[derive(Clone)]
pub struct ChatStore {
    dir: Option<PathBuf>,
    /// Serializes writes and the pruning that follows them.
    lock: Arc<Mutex<()>>,
}

impl ChatStore {
    pub fn load_default() -> Self {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        Self { dir: home.map(|h| PathBuf::from(h).join(".slurp").join("ai-chats")), lock: Arc::default() }
    }

    pub fn at(dir: PathBuf) -> Self {
        Self { dir: Some(dir), lock: Arc::default() }
    }

    fn dir(&self) -> Result<&PathBuf, Failure> {
        self.dir.as_ref().ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "No home directory to save chats in"))
    }

    fn path(&self, id: &str) -> Result<PathBuf, Failure> {
        if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(fail(StatusCode::BAD_REQUEST, "Invalid chat id"));
        }
        Ok(self.dir()?.join(format!("{id}.json")))
    }

    fn read_all(&self) -> Vec<Chat> {
        let Ok(dir) = self.dir() else { return Vec::new() };
        let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
        let mut chats: Vec<Chat> = entries
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect();
        chats.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        chats
    }
}

fn summary(chat: &Chat) -> Value {
    let turns = chat.messages.iter().filter(|m| m["role"] == "user").count();
    json!({ "id": chat.id, "title": chat.title, "updated_at": chat.updated_at, "provider": chat.provider, "questions": turns })
}

/// `GET /api/ai/chats` — newest first, without the messages.
pub async fn list(Extension(store): Extension<ChatStore>) -> Json<Value> {
    Json(json!({ "chats": store.read_all().iter().map(summary).collect::<Vec<_>>() }))
}

/// `GET /api/ai/chats/:id`
pub async fn get(Extension(store): Extension<ChatStore>, Path(id): Path<String>) -> Result<Json<Chat>, Failure> {
    let bytes = std::fs::read(store.path(&id)?).map_err(|_| fail(StatusCode::NOT_FOUND, "Chat not found"))?;
    serde_json::from_slice(&bytes).map(Json).map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "This chat file is damaged"))
}

/// `PUT /api/ai/chats/:id` — creates or replaces a chat.
pub async fn put(Extension(store): Extension<ChatStore>, Path(id): Path<String>, Json(mut chat): Json<Chat>) -> Result<Json<Value>, Failure> {
    let path = store.path(&id)?;
    if chat.messages.is_empty() || chat.messages.len() > 400 {
        return Err(fail(StatusCode::BAD_REQUEST, "A chat holds between 1 and 400 messages"));
    }
    chat.id = id;
    chat.title = chat.title.trim().chars().filter(|c| !c.is_control()).take(120).collect();
    if chat.title.is_empty() {
        chat.title = "Untitled chat".into();
    }
    chat.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let bytes = serde_json::to_vec(&chat).map_err(|_| fail(StatusCode::BAD_REQUEST, "Invalid chat"))?;
    if bytes.len() > MAX_BYTES {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "This chat is too long to save. Start a new chat"));
    }
    let _guard = store.lock.lock().await;
    let dir = store.dir()?.clone();
    let write = || -> anyhow::Result<()> {
        proxy_core::private_files::directory(&dir)?;
        let temporary = path.with_extension("tmp");
        let _ = std::fs::remove_file(&temporary);
        proxy_core::private_files::create(&temporary, &bytes)?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    };
    write().map_err(|error| {
        tracing::error!("cannot save AI chat: {error:#}");
        fail(StatusCode::INTERNAL_SERVER_ERROR, "Could not save the chat")
    })?;
    for old in store.read_all().into_iter().skip(MAX_CHATS) {
        if let Ok(path) = store.path(&old.id) {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(Json(summary(&chat)))
}

/// `DELETE /api/ai/chats/:id`
pub async fn delete(Extension(store): Extension<ChatStore>, Path(id): Path<String>) -> Result<StatusCode, Failure> {
    let path = store.path(&id)?;
    let _guard = store.lock.lock().await;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(fail(StatusCode::NOT_FOUND, "Chat not found")),
        Err(_) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "Could not delete the chat")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chat(title: &str, question: &str) -> Chat {
        Chat {
            id: String::new(),
            title: title.into(),
            updated_at: String::new(),
            provider: Some("local".into()),
            messages: vec![json!({"role":"user","content":question}), json!({"role":"assistant","content":"answer"})],
            proposals: json!({}),
        }
    }

    #[tokio::test]
    async fn saves_lists_reopens_and_deletes_chats() {
        let dir = tempfile::tempdir().unwrap();
        let store = ChatStore::at(dir.path().join("ai-chats"));
        let Json(listed) = list(Extension(store.clone())).await;
        assert_eq!(listed["chats"], json!([]), "no folder yet is an empty list");

        put(Extension(store.clone()), Path("first".into()), Json(chat("  IDOR on users\n", "q1"))).await.unwrap();
        put(Extension(store.clone()), Path("second".into()), Json(chat("", "q2"))).await.unwrap();
        let Json(listed) = list(Extension(store.clone())).await;
        let ids: Vec<&str> = listed["chats"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["second", "first"], "newest first");
        assert_eq!(listed["chats"][1]["title"], "IDOR on users");
        assert_eq!(listed["chats"][0]["title"], "Untitled chat");
        assert_eq!(listed["chats"][0]["questions"], 1);
        assert!(listed["chats"][0].get("messages").is_none());

        let Json(opened) = get(Extension(store.clone()), Path("first".into())).await.unwrap();
        assert_eq!(opened.messages[0]["content"], "q1");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("ai-chats/first.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        assert_eq!(delete(Extension(store.clone()), Path("first".into())).await.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(get(Extension(store.clone()), Path("first".into())).await.unwrap_err().0, StatusCode::NOT_FOUND);
        assert_eq!(get(Extension(store.clone()), Path("../ai-providers".into())).await.unwrap_err().0, StatusCode::BAD_REQUEST);
        let empty = Chat { messages: vec![], ..chat("x", "y") };
        assert_eq!(put(Extension(store), Path("third".into()), Json(empty)).await.unwrap_err().0, StatusCode::BAD_REQUEST);
    }
}
