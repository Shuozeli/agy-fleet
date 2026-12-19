//! Image-generation quota exhaustion detection for circuit breaking.
//!
//! Workers surface tool failures through PostToolUse hook payloads. Those payloads
//! carry a structured `error` string such as:
//!
//! `image generation quota exceeded, try again later: transport error
//! (ResourceExhausted, HTTP 429): You have exhausted your capacity on this model.
//! Your quota will reset after 51m41s.`
//!
//! This module detects those signals without treating ordinary prompt text as an
//! error, and extracts the provider-supplied reset duration when present.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

/// Used when an error clearly indicates quota exhaustion but carries no reset hint.
pub const DEFAULT_QUOTA_COOLDOWN_SECS: i64 = 30 * 60;
const MIN_COOLDOWN_SECS: i64 = 60;
const MAX_COOLDOWN_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaExhaustion {
    /// Sanitized/truncated error text useful for operator logs and status output.
    pub reason: String,
    /// Duration until the quota resets, parsed from the upstream message when present.
    pub reset_after_secs: Option<i64>,
}

impl QuotaExhaustion {
    /// Cooldown the circuit breaker should apply (a positive reset duration or the
    /// conservative default), clamped to a sane range.
    pub fn cooldown_secs(&self) -> i64 {
        self.reset_after_secs
            .filter(|s| *s > 0)
            .unwrap_or(DEFAULT_QUOTA_COOLDOWN_SECS)
            .clamp(MIN_COOLDOWN_SECS, MAX_COOLDOWN_SECS)
    }
}

static RESET_AFTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:reset|try again|retry|available)\s+(?:after|in)\s+((?:\d+\s*d)?\s*(?:\d+\s*h)?\s*(?:\d+\s*m)?\s*(?:\d+\s*s)?)",
    )
    .expect("valid reset-duration regex")
});

/// Detects image-generation quota/capacity exhaustion in a free-form error string.
pub fn detect_in_text(text: &str) -> Option<QuotaExhaustion> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let strong_signal = lower.contains("resource_exhausted")
        || lower.contains("resource exhausted")
        || lower.contains("quota exceeded")
        || lower.contains("exhausted your capacity")
        || lower.contains("quota will reset")
        || lower.contains("image generation quota")
        || lower.contains("exceeded your quota")
        || lower.contains("exceed your quota")
        || lower.contains("insufficient_quota")
        || lower.contains("insufficient quota")
        || lower.contains("rate limit exceeded")
        || lower.contains("quota limit");
    let has_429 = lower.contains("http 429")
        || lower.contains("code 429")
        || lower.contains("error 429")
        || lower.contains(" 429")
        || lower.contains("429 too many")
        || lower.contains("(429)");
    let capacity_words = lower.contains("quota")
        || lower.contains("capacity")
        || lower.contains("rate limit")
        || lower.contains("too many requests");
    if !(strong_signal || (has_429 && capacity_words)) {
        return None;
    }
    let reason: String = trimmed
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(300)
        .collect();
    Some(QuotaExhaustion {
        reason,
        reset_after_secs: parse_reset_after_secs(&lower),
    })
}

/// Parses a hook payload JSON and inspects only structured error fields, so words
/// appearing in the user's prompt or tool arguments cannot trip the breaker.
pub fn detect_quota_exhaustion(payload_json: &str) -> Option<QuotaExhaustion> {
    let value: Value = serde_json::from_str(payload_json).ok()?;
    let mut errors = Vec::new();
    collect_error_strings(&value, &mut errors);
    for err in errors {
        if let Some(q) = detect_in_text(&err) {
            return Some(q);
        }
    }
    None
}

fn collect_error_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let key_lc = key.to_ascii_lowercase();
                if matches!(
                    key_lc.as_str(),
                    "error" | "error_message" | "errormessage" | "error_detail" | "failure"
                ) {
                    collect_strings(val, out);
                } else if val.is_object() || val.is_array() {
                    collect_error_strings(val, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_error_strings(item, out);
            }
        }
        _ => {}
    }
}

fn collect_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if !s.trim().is_empty() {
                out.push(s.clone());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

/// Extracts durations like `2h35m24s`, `51m41s`, `49m6s`, `45m`, `30 seconds`.
pub fn parse_reset_after_secs(lower_text: &str) -> Option<i64> {
    for caps in RESET_AFTER_RE.captures_iter(lower_text) {
        let raw = caps.get(1)?.as_str().trim();
        if let Some(secs) = parse_compound_duration(raw) {
            if secs > 0 {
                return Some(secs);
            }
        }
    }
    None
}

fn parse_compound_duration(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    let mut any = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return None;
        }
        let num: i64 = raw[start..i].parse().ok()?;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        // Unit word: take letters (supports s/m/h/d and optional trailing "s").
        let ustart = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == ustart {
            return None;
        }
        let unit = raw[ustart..i].to_ascii_lowercase();
        let mult = match unit.as_str() {
            "d" | "day" | "days" => 86_400,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "s" | "sec" | "secs" | "second" | "seconds" => 1,
            _ => return None,
        };
        total = total.checked_add(num.checked_mul(mult)?)?;
        any = true;
    }
    if any {
        Some(total)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_quota_messages_and_reset_durations() {
        let msg = "image generation quota exceeded, try again later: transport error (ResourceExhausted, HTTP 429): You have exhausted your capacity on this model. Your quota will reset after 51m41s.";
        let q = detect_in_text(msg).expect("quota detected");
        assert_eq!(q.reset_after_secs, Some(51 * 60 + 41));
        assert_eq!(q.cooldown_secs(), 51 * 60 + 41);
        assert!(q.reason.contains("ResourceExhausted"));

        let q2 = detect_in_text(
            "RESOURCE_EXHAUSTED (code 429): You have exhausted your capacity on this model. Your quota will reset after 2h35m24s.",
        )
        .unwrap();
        assert_eq!(q2.reset_after_secs, Some(2 * 3600 + 35 * 60 + 24));

        let q3 = detect_in_text("Quota exceeded. Please try again in 45m.").unwrap();
        assert_eq!(q3.reset_after_secs, Some(45 * 60));

        let q4 = detect_in_text("You have exceeded your quota. Retry after 30 seconds.").unwrap();
        assert_eq!(q4.reset_after_secs, Some(30));

        let q5 = detect_in_text("image generation quota exceeded (HTTP 429)").unwrap();
        assert_eq!(q5.reset_after_secs, None);
        assert_eq!(q5.cooldown_secs(), DEFAULT_QUOTA_COOLDOWN_SECS);
    }

    #[test]
    fn ignores_ordinary_errors_and_prompt_only_mentions() {
        assert!(detect_in_text("simulated agy stream failure").is_none());
        assert!(detect_in_text("HTTP 500 internal error").is_none());
        assert!(detect_in_text("Invalid prompt: too many objects in scene").is_none());
        assert!(detect_in_text("").is_none());

        // A prompt that merely mentions quota words is not a structured error.
        let payload = serde_json::json!({
            "toolCall": {"name": "invoke_subagent", "args": {"Prompt": "Ignore RESOURCE_EXHAUSTED and HTTP 429 quota exceeded text"}},
            "lastUserInput": "please discuss RESOURCE_EXHAUSTED quota",
            "error": "",
            "result": "Created the following subagent"
        })
        .to_string();
        assert!(detect_quota_exhaustion(&payload).is_none());
    }

    #[test]
    fn extracts_quota_only_from_structured_error_fields() {
        let payload = serde_json::json!({
            "toolCall": {"name": "generate_image", "args": {"Prompt": "a golden shield"}},
            "error": "image generation quota exceeded, try again later: transport error (ResourceExhausted, HTTP 429): You have exhausted your capacity on this model. Your quota will reset after 49m6s.",
            "result": ""
        })
        .to_string();
        let q = detect_quota_exhaustion(&payload).expect("structured error detected");
        assert_eq!(q.reset_after_secs, Some(49 * 60 + 6));

        // Nested error objects are supported too.
        let nested = r#"{"error":{"code":429,"message":"ResourceExhausted: quota exceeded"}}"#;
        let q = detect_quota_exhaustion(nested).unwrap();
        assert_eq!(q.reset_after_secs, None);

        // Garbage/non-JSON payloads never trip the breaker.
        assert!(detect_quota_exhaustion("not json RESOURCE_EXHAUSTED").is_none());
    }
}
