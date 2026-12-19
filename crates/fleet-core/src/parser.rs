use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedStreamEvent {
    ConversationStarted {
        conversation_id: String,
    },
    Thinking {
        text: String,
    },
    ToolCall {
        tool_name: String,
        is_image_gen: bool,
        args_json: String,
    },
    ToolResult {
        tool_name: String,
        output_summary: String,
        image_paths: Vec<String>,
    },
    TextDelta {
        text: String,
    },
    FinalResult {
        conversation_id: Option<String>,
        text: String,
    },
    Error {
        message: String,
    },
}

/// Strips ANSI CSI / OSC terminal escape sequences.
pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap()
    });
    re.replace_all(input, "").into_owned()
}

/// Extracts the Google OAuth sign-in URL printed by `agy login --no-browser`.
pub fn extract_oauth_url(output: &str) -> Option<String> {
    static GOOGLE_URL_RE: OnceLock<Regex> = OnceLock::new();
    static ANY_HTTPS_RE: OnceLock<Regex> = OnceLock::new();

    let clean = strip_ansi(output);
    let google_re = GOOGLE_URL_RE
        .get_or_init(|| Regex::new(r#"https://accounts\.google\.com/[^\s"'<>)\]]+"#).unwrap());
    if let Some(m) = google_re.find(&clean) {
        return Some(trim_url_trailing(m.as_str()));
    }

    let any_re = ANY_HTTPS_RE
        .get_or_init(|| Regex::new(r#"https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"#).unwrap());
    any_re.find(&clean).map(|m| trim_url_trailing(m.as_str()))
}

fn trim_url_trailing(url: &str) -> String {
    url.trim_end_matches(&['.', ',', ';', ')', ']', '>', '"', '\''][..])
        .to_string()
}

/// Extracts the conversation/session ID from any `stream-json` NDJSON line,
/// including native `agy 1.6+` `step_update` and `result` envelopes.
pub fn extract_stream_conversation_id(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    for container in [Some(&val), val.get("step_update"), val.get("result")] {
        let Some(obj) = container else { continue };
        for key in [
            "conversation_id",
            "conversationId",
            "session_id",
            "sessionId",
        ] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

/// Parses a single NDJSON line from `agy -p --output-format stream-json`.
pub fn parse_stream_json_line(line: &str) -> Option<ParsedStreamEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;

    let event_type = val
        .get("type")
        .or_else(|| val.get("event"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let conv_id = val
        .get("conversation_id")
        .or_else(|| val.get("conversationId"))
        .or_else(|| val.get("session_id"))
        .or_else(|| val.get("sessionId"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    match event_type.as_str() {
        "session" | "init" | "conversation_started" | "system" => conv_id
            .map(|conversation_id| ParsedStreamEvent::ConversationStarted { conversation_id }),
        "step_update" => parse_agy_step_update(&val),
        "thinking" | "thought" | "reasoning" => {
            let text = val
                .get("text")
                .or_else(|| val.get("content"))
                .or_else(|| val.get("delta"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(ParsedStreamEvent::Thinking { text })
        }
        "tool_call" | "tool_use" | "subagent_call" => {
            let tool_name = val
                .get("tool_name")
                .or_else(|| val.get("name"))
                .or_else(|| val.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_tool")
                .to_string();
            let args_val = val
                .get("args")
                .or_else(|| val.get("input"))
                .or_else(|| val.get("arguments"))
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let args_json = serde_json::to_string(&args_val).unwrap_or_else(|_| "{}".to_string());
            let is_image_gen = is_image_generation_tool(&tool_name, &args_json);
            Some(ParsedStreamEvent::ToolCall {
                tool_name,
                is_image_gen,
                args_json,
            })
        }
        "tool_result" | "subagent_result" => {
            let tool_name = val
                .get("tool_name")
                .or_else(|| val.get("name"))
                .or_else(|| val.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_tool")
                .to_string();
            let output_summary = val
                .get("output")
                .or_else(|| val.get("result"))
                .or_else(|| val.get("content"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            let image_paths = extract_image_paths_from_json(&val)
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            Some(ParsedStreamEvent::ToolResult {
                tool_name,
                output_summary,
                image_paths,
            })
        }
        "result" | "final" | "done" | "turn_complete" => {
            if let Some(res_obj) = val.get("result").and_then(|v| v.as_object()) {
                let nested_conv = res_obj
                    .get("conversation_id")
                    .or_else(|| res_obj.get("conversationId"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or(conv_id);
                let status = res_obj
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("SUCCESS");
                if status.eq_ignore_ascii_case("ERROR") {
                    let err_msg = res_obj
                        .get("error")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("agy turn returned ERROR")
                        .to_string();
                    return Some(ParsedStreamEvent::Error { message: err_msg });
                }
                let text = res_obj
                    .get("response")
                    .or_else(|| res_obj.get("text"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                return Some(ParsedStreamEvent::FinalResult {
                    conversation_id: nested_conv,
                    text,
                });
            }
            let text = val
                .get("result")
                .or_else(|| val.get("text"))
                .or_else(|| val.get("content"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(ParsedStreamEvent::FinalResult {
                conversation_id: conv_id,
                text,
            })
        }
        "error" => {
            let message = val
                .get("error")
                .or_else(|| val.get("message"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_else(|| "unknown agy stream error".to_string());
            Some(ParsedStreamEvent::Error { message })
        }
        "text" | "delta" | "assistant" | "message" => {
            let text = val
                .get("text")
                .or_else(|| val.get("delta"))
                .or_else(|| val.get("content"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if text.is_empty() {
                conv_id.map(|conversation_id| ParsedStreamEvent::ConversationStarted {
                    conversation_id,
                })
            } else {
                Some(ParsedStreamEvent::TextDelta { text })
            }
        }
        _ => conv_id
            .map(|conversation_id| ParsedStreamEvent::ConversationStarted { conversation_id }),
    }
}

pub fn is_image_generation_tool(tool_name: &str, args_json: &str) -> bool {
    let tool_lc = tool_name.to_ascii_lowercase();
    let args_lc = args_json.to_ascii_lowercase();
    tool_lc.contains("image")
        || (tool_lc.contains("subagent") && args_lc.contains("image-generator"))
        || args_lc.contains("image_generator")
        || args_lc.contains("image-generator")
}

/// Parses native `agy 1.6+` `{"event":"step_update","step_update":{...}}` NDJSON events.
fn parse_agy_step_update(val: &Value) -> Option<ParsedStreamEvent> {
    let su = val.get("step_update")?;
    let step_type = su.get("step_type").and_then(|v| v.as_str()).unwrap_or("");
    let state = su.get("state").and_then(|v| v.as_str()).unwrap_or("");

    match step_type {
        "tool" => {
            let tool_name = su
                .get("tool_name")
                .or_else(|| su.get("tool_info").and_then(|t| t.get("name")))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown_tool")
                .to_string();
            let params_val = su
                .get("tool_info")
                .and_then(|t| t.get("parameters"))
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            let args_json = serde_json::to_string(&params_val).unwrap_or_else(|_| "{}".to_string());

            if state.eq_ignore_ascii_case("DONE") {
                let output_summary = su
                    .get("tool_info")
                    .and_then(|t| t.get("output"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let image_paths = extract_image_paths_from_json(su)
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                Some(ParsedStreamEvent::ToolResult {
                    tool_name,
                    output_summary,
                    image_paths,
                })
            } else {
                let is_image_gen = is_image_generation_tool(&tool_name, &args_json);
                Some(ParsedStreamEvent::ToolCall {
                    tool_name,
                    is_image_gen,
                    args_json,
                })
            }
        }
        "agent_response" => {
            let delta = su.get("text_delta").and_then(|v| v.as_str()).unwrap_or("");
            if !delta.trim().is_empty() && state.eq_ignore_ascii_case("DONE") {
                Some(ParsedStreamEvent::TextDelta {
                    text: delta.to_string(),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Recursively extracts candidate image file paths (`.png`, `.jpg`, `.jpeg`, `.webp`) from a JSON payload.
pub fn extract_image_paths_from_json(value: &Value) -> Vec<PathBuf> {
    let mut found = BTreeSet::new();
    collect_image_paths(value, &mut found);
    found.into_iter().map(PathBuf::from).collect()
}

fn collect_image_paths(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) => {
            for token in s.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';'
                    )
            }) {
                let raw = token.trim_end_matches('.');
                let candidate = raw.strip_prefix("file://").unwrap_or(raw);
                if candidate.is_empty() || candidate.contains("://") || candidate.starts_with("//")
                {
                    continue;
                }
                if is_image_extension(candidate) {
                    out.insert(candidate.to_string());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_image_paths(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_image_paths(v, out);
            }
        }
        _ => {}
    }
}

pub fn is_image_extension(path: &str) -> bool {
    let lc = path.to_ascii_lowercase();
    lc.ends_with(".png") || lc.ends_with(".jpg") || lc.ends_with(".jpeg") || lc.ends_with(".webp")
}

/// Extracts the signed-in Google account email from `agy login --status` output,
/// e.g. `Signed in as user@gmail.com (Google OAuth).`
pub fn extract_signed_in_email(output: &str) -> Option<String> {
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    let clean = strip_ansi(output);
    let re = EMAIL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b").unwrap()
    });
    re.captures(&clean)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_ascii_lowercase())
}

/// Appends a standard Google OAuth `login_hint` query parameter to an authorization URL.
pub fn append_oauth_login_hint(auth_url: &str, login_hint: &str) -> String {
    let hint = login_hint.trim();
    if hint.is_empty() || auth_url.contains("login_hint=") {
        return auth_url.to_string();
    }
    let sep = if auth_url.contains('?') { '&' } else { '?' };
    let encoded: String = hint
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect();
    format!("{auth_url}{sep}login_hint={encoded}")
}

/// Redacts sensitive tokens / OAuth authorization codes before logging.
pub fn redact_sensitive(input: &str) -> String {
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static OAUTH_CODE_RE: OnceLock<Regex> = OnceLock::new();

    let bearer_re =
        BEARER_RE.get_or_init(|| Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._\-~+/]+=*").unwrap());
    let s1 = bearer_re.replace_all(input, "${1}[REDACTED]");

    let code_re = OAUTH_CODE_RE.get_or_init(|| Regex::new(r"\b4/0[A-Za-z0-9_\-]{12,}\b").unwrap());
    code_re
        .replace_all(&s1, "[REDACTED_OAUTH_CODE]")
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_oauth_url_through_ansi_sequences() {
        let raw = "\x1b[32mOpen this URL in your browser:\x1b[0m\r\n  https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&scope=email.\r\nPaste authorization code: ";
        let url = extract_oauth_url(raw).expect("url found");
        assert_eq!(
            url,
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&scope=email"
        );
    }

    #[test]
    fn parses_stream_json_events_and_detects_image_generator() {
        let init_line = r#"{"type":"init","conversation_id":"conv-42"}"#;
        assert_eq!(
            parse_stream_json_line(init_line),
            Some(ParsedStreamEvent::ConversationStarted {
                conversation_id: "conv-42".into()
            })
        );

        let tool_line = r#"{"type":"tool_call","tool_name":"invoke_subagent","args":{"TypeName":"image-generator","Prompt":"isometric forest cabin"}}"#;
        match parse_stream_json_line(tool_line) {
            Some(ParsedStreamEvent::ToolCall {
                tool_name,
                is_image_gen,
                ..
            }) => {
                assert_eq!(tool_name, "invoke_subagent");
                assert!(is_image_gen);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }

        let res_line = r#"{"type":"tool_result","tool_name":"invoke_subagent","result":"Saved image to /workspace/out/cabin.png and /workspace/out/cabin_2.webp"}"#;
        match parse_stream_json_line(res_line) {
            Some(ParsedStreamEvent::ToolResult { image_paths, .. }) => {
                assert_eq!(
                    image_paths,
                    vec!["/workspace/out/cabin.png", "/workspace/out/cabin_2.webp"]
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }

        assert!(parse_stream_json_line("not json at all").is_none());
    }

    #[test]
    fn redacts_bearer_tokens_and_google_oauth_codes() {
        let raw = "Authorization: Bearer eyJhbGci.payload.sig code=4/0AeaYSHA1234567890abcdef";
        let clean = redact_sensitive(raw);
        assert!(!clean.contains("eyJhbGci"));
        assert!(!clean.contains("4/0AeaYSHA"));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("[REDACTED_OAUTH_CODE]"));
    }

    #[test]
    fn ignores_remote_image_urls_and_extracts_nested_local_paths() {
        let val = serde_json::json!({
            "nested": [
                "See https://cdn.example.com/preview.png for reference",
                { "saved": "./out/boss_sheet.jpg", "alt": "/workspace/icons/gem.PNG" }
            ]
        });
        let paths: Vec<String> = extract_image_paths_from_json(&val)
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            paths,
            vec!["./out/boss_sheet.jpg", "/workspace/icons/gem.PNG"]
        );
    }

    #[test]
    fn extracts_signed_in_email_and_appends_login_hint() {
        let out = "Signed in as Artist.One@Studio.Example.com (Google OAuth).\n";
        assert_eq!(
            extract_signed_in_email(out).as_deref(),
            Some("artist.one@studio.example.com")
        );
        assert_eq!(extract_signed_in_email("Not signed in."), None);

        let url = "https://accounts.google.com/o/oauth2/auth?client_id=123&state=abc";
        let hinted = append_oauth_login_hint(url, "artist+1@gmail.com");
        assert_eq!(
            hinted,
            "https://accounts.google.com/o/oauth2/auth?client_id=123&state=abc&login_hint=artist%2B1%40gmail.com"
        );
        // Does not duplicate if already present
        assert_eq!(append_oauth_login_hint(&hinted, "other@gmail.com"), hinted);
    }

    #[test]
    fn parses_agy_1_6_step_update_and_nested_result_events() {
        let tool_active = r#"{"event":"step_update","step_update":{"conversation_id":"c1","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"invoke_subagent","tool_info":{"name":"invoke_subagent","parameters":{"TypeName":"image-generator"}}}}"#;
        match parse_stream_json_line(tool_active) {
            Some(ParsedStreamEvent::ToolCall {
                tool_name,
                is_image_gen,
                ..
            }) => {
                assert_eq!(tool_name, "invoke_subagent");
                assert!(is_image_gen);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let res_ok = r#"{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"Saved /home/agy/pikachu.jpg"}}"#;
        assert_eq!(
            parse_stream_json_line(res_ok),
            Some(ParsedStreamEvent::FinalResult {
                conversation_id: Some("c1".into()),
                text: "Saved /home/agy/pikachu.jpg".into(),
            })
        );

        let res_err = r#"{"event":"result","result":{"conversation_id":"","status":"ERROR","error":"unknown agent"}}"#;
        assert_eq!(
            parse_stream_json_line(res_err),
            Some(ParsedStreamEvent::Error {
                message: "unknown agent".into()
            })
        );

        assert_eq!(
            extract_stream_conversation_id(tool_active).as_deref(),
            Some("c1")
        );
        assert_eq!(
            extract_stream_conversation_id(res_ok).as_deref(),
            Some("c1")
        );
        assert_eq!(extract_stream_conversation_id(res_err), None);

        let markdown = serde_json::json!(
            "Generated [icon](file:///home/agy/out/hero.jpg) and `/home/agy/out/alt.png` (ignore https://cdn.example.com/a.png)"
        );
        let paths: Vec<String> = extract_image_paths_from_json(&markdown)
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            paths,
            vec!["/home/agy/out/alt.png", "/home/agy/out/hero.jpg"]
        );
    }
}
