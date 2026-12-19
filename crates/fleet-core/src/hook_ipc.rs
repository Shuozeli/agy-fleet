use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEventKind {
    Prompt,
    PreTool,
    PostTool,
    Stop,
}

impl HookEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            HookEventKind::Prompt => "prompt",
            HookEventKind::PreTool => "pre_tool",
            HookEventKind::PostTool => "post_tool",
            HookEventKind::Stop => "stop",
        }
    }
}

/// Request sent from `agy-audit-hook` to local `agy-proxy` over Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookIpcRequest {
    pub event: HookEventKind,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub game_project: Option<String>,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub raw_payload: serde_json::Value,
    #[serde(default)]
    pub discovered_image_paths: Vec<String>,
}

/// Response returned from `agy-proxy` to `agy-audit-hook` (and printed to stdout for `agy`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookIpcResponse {
    /// One of "allow", "deny", "ask".
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_ids: Vec<String>,
}

impl HookIpcResponse {
    pub fn allow() -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
            asset_ids: Vec::new(),
        }
    }

    pub fn allow_with_assets(asset_ids: Vec<String>) -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
            asset_ids,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: "deny".to_string(),
            reason: Some(reason.into()),
            asset_ids: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_hook_ipc_messages() {
        let req = HookIpcRequest {
            event: HookEventKind::PostTool,
            job_id: Some("job-123".into()),
            batch_id: Some("batch-456".into()),
            game_project: Some("aurora".into()),
            conversation_id: Some("conv-1".into()),
            tool_name: Some("invoke_subagent".into()),
            raw_payload: serde_json::json!({"tool": "invoke_subagent", "result": "/workspace/hero.png"}),
            discovered_image_paths: vec!["/workspace/hero.png".into()],
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: HookIpcRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.event, HookEventKind::PostTool);
        assert_eq!(decoded.discovered_image_paths, vec!["/workspace/hero.png"]);

        let resp = HookIpcResponse::deny("blocked by studio policy");
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert!(resp_json.contains("\"decision\":\"deny\""));
        assert!(!resp_json.contains("asset_ids"));
    }
}
