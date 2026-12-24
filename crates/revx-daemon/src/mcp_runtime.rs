use super::CapabilityService;
use anyhow::{Context, Result};
use revx_core::{CapabilityRequest, CapabilityResponse};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use uuid::Uuid;

pub(crate) const TASK_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub(crate) const TASK_POLL_INTERVAL_MS: u64 = 1_000;
pub(crate) const RESPONSE_PAGE_BYTES: usize = 24 * 1024;

#[derive(Clone)]
pub(crate) struct TaskManager {
    dir: PathBuf,
    tasks: Arc<Mutex<HashMap<String, TaskRecord>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TaskRecord {
    pub task_id: String,
    pub tool_name: String,
    pub status: String,
    pub status_message: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub ttl_ms: u64,
    pub poll_interval_ms: u64,
    pub cancel_requested: bool,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

impl TaskRecord {
    fn public_json(&self) -> serde_json::Value {
        let mut value = serde_json::json!({
            "taskId": self.task_id,
            "status": self.status,
            "createdAt": self.created_at,
            "lastUpdatedAt": self.updated_at,
            "ttlMs": self.ttl_ms,
            "pollIntervalMs": self.poll_interval_ms,
            "cancelRequested": self.cancel_requested,
        });
        if let Some(message) = &self.status_message {
            value["statusMessage"] = serde_json::Value::String(message.clone());
        }
        if let Some(error) = &self.error {
            value["error"] = serde_json::json!({
                "code": -32603,
                "message": error,
            });
        }
        value
    }

    pub(crate) fn create_task_result(&self) -> serde_json::Value {
        let mut value = self.public_json();
        value["resultType"] = serde_json::Value::String("task".to_string());
        value
    }
}

impl TaskManager {
    pub(crate) fn new(workspace_root: &Path) -> Self {
        let dir = workspace_root.join(".revx").join("cache").join("mcp_tasks");
        Self {
            dir,
            tasks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn path(&self, task_id: &str) -> PathBuf {
        self.dir.join(format!("{task_id}.json"))
    }

    fn valid_id(task_id: &str) -> bool {
        !task_id.is_empty()
            && task_id.len() <= 64
            && task_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }

    fn persist(&self, record: &TaskRecord) -> Result<()> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("create {}", self.dir.display()))?;
        let path = self.path(&record.task_id);
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec(record)?;
        std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, &path).with_context(|| format!("rename {}", path.display()))?;
        Ok(())
    }

    fn load_from_disk(&self, task_id: &str) -> Option<TaskRecord> {
        if !Self::valid_id(task_id) {
            return None;
        }
        let raw = std::fs::read(self.path(task_id)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub(crate) fn start(
        &self,
        service: CapabilityService,
        tool_name: String,
        request: CapabilityRequest,
    ) -> Result<TaskRecord> {
        let task_id = Uuid::new_v4().simple().to_string();
        let now = revx_core::utc_now().to_rfc3339();
        let record = TaskRecord {
            task_id: task_id.clone(),
            tool_name,
            status: "working".to_string(),
            status_message: Some("queued".to_string()),
            created_at: now.clone(),
            updated_at: now,
            ttl_ms: TASK_TTL_MS,
            poll_interval_ms: TASK_POLL_INTERVAL_MS,
            cancel_requested: false,
            result: None,
            error: None,
        };
        self.persist(&record)?;
        self.tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(task_id.clone(), record.clone());
        let manager = self.clone();
        thread::spawn(move || {
            let outcome = service.dispatch(request);
            manager.finish(&task_id, outcome);
        });
        Ok(record)
    }

    fn finish(&self, task_id: &str, outcome: Result<CapabilityResponse>) {
        let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        let Some(record) = guard.get_mut(task_id) else {
            return;
        };
        record.updated_at = revx_core::utc_now().to_rfc3339();
        if record.cancel_requested {
            record.status = "cancelled".to_string();
            record.status_message = Some("cancelled before completion".to_string());
            record.result = None;
            record.error = None;
        } else {
            match outcome {
                Ok(response) => {
                    record.status = "completed".to_string();
                    record.status_message = Some("completed".to_string());
                    record.result = serde_json::to_value(response).ok();
                }
                Err(error) => {
                    record.status = "failed".to_string();
                    record.status_message = Some("failed".to_string());
                    record.error = Some(format!("{error:#}"));
                }
            }
        }
        let snapshot = record.clone();
        if let Err(error) = self.persist(&snapshot) {
            eprintln!(
                "revx mcp task {} persist failed: {error:#}",
                snapshot.task_id
            );
        }
        drop(guard);
    }

    pub(crate) fn get(&self, task_id: &str) -> Option<TaskRecord> {
        if !Self::valid_id(task_id) {
            return None;
        }
        let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(record) = guard.get(task_id) {
            return Some(record.clone());
        }
        if let Some(record) = self.load_from_disk(task_id) {
            guard.insert(task_id.to_string(), record.clone());
            return Some(record);
        }
        None
    }

    pub(crate) fn cancel(&self, task_id: &str) -> Option<TaskRecord> {
        let mut guard = self.tasks.lock().unwrap_or_else(|p| p.into_inner());
        if !guard.contains_key(task_id)
            && let Some(record) = self.load_from_disk(task_id)
        {
            guard.insert(task_id.to_string(), record);
        }
        let record = guard.get_mut(task_id)?;
        if record.status == "working" || record.status == "input_required" {
            record.cancel_requested = true;
            record.updated_at = revx_core::utc_now().to_rfc3339();
            record.status_message = Some("cancellation requested".to_string());
        }
        let snapshot = record.clone();
        let _ = self.persist(&snapshot);
        drop(guard);
        Some(snapshot)
    }

    pub(crate) fn task_result(&self, record: &TaskRecord) -> serde_json::Value {
        record.public_json()
    }
}

#[derive(Clone)]
pub(crate) struct ResponseStore {
    dir: PathBuf,
    cache: Arc<Mutex<HashMap<String, Arc<Vec<u8>>>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResponsePage {
    pub text: String,
    pub next_cursor: Option<String>,
    pub offset: usize,
    pub total_bytes: usize,
}

impl ResponseStore {
    pub(crate) fn new(workspace_root: &Path) -> Self {
        let dir = workspace_root
            .join(".revx")
            .join("cache")
            .join("mcp_responses");
        Self {
            dir,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn valid_id(id: &str) -> bool {
        !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric())
    }

    pub(crate) fn store(&self, bytes: Vec<u8>) -> Result<(String, usize)> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("create {}", self.dir.display()))?;
        let id = Uuid::new_v4().simple().to_string();
        let total = bytes.len();
        let path = self.path(&id);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, &path).with_context(|| format!("rename {}", path.display()))?;
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), Arc::new(bytes));
        Ok((id, total))
    }

    fn bytes(&self, id: &str) -> Option<Arc<Vec<u8>>> {
        if !Self::valid_id(id) {
            return None;
        }
        if let Some(bytes) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
        {
            return Some(bytes);
        }
        let raw = std::fs::read(self.path(id)).ok()?;
        let bytes = Arc::new(raw);
        self.cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.to_string(), bytes.clone());
        Some(bytes)
    }

    pub(crate) fn page(&self, cursor: &str, max_bytes: usize) -> Option<ResponsePage> {
        let (id, offset_raw) = cursor.split_once(':')?;
        let offset = offset_raw.parse::<usize>().ok()?;
        let bytes = self.bytes(id)?;
        let total_bytes = bytes.len();
        if offset > total_bytes {
            return None;
        }
        let max_bytes = max_bytes.clamp(256, 64 * 1024);
        let end = offset.saturating_add(max_bytes).min(total_bytes);
        let text = String::from_utf8_lossy(&bytes[offset..end]).to_string();
        let next_cursor = (end < total_bytes).then(|| format!("{id}:{end}"));
        Some(ResponsePage {
            text,
            next_cursor,
            offset,
            total_bytes,
        })
    }
}
