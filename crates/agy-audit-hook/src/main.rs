use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use fleet_core::hook_ipc::{HookEventKind, HookIpcRequest, HookIpcResponse};
use fleet_core::parser::{extract_image_paths_from_json, is_image_extension};
use fleet_core::vault::sha256_hex;
use serde_json::Value;

#[derive(Parser, Debug)]
#[command(
    name = "agy-audit-hook",
    about = "Lifecycle hook binary for Antigravity hooks.json"
)]
struct Args {
    /// Hook event type: prompt | pre_tool | post_tool | stop
    #[arg(long)]
    event: String,

    /// Path to local agy-proxy Unix socket
    #[arg(long, env = "AGY_FLEET_SOCK", default_value = "/tmp/agy-proxy.sock")]
    socket: PathBuf,

    /// If true, deny execution when agy-proxy socket is unreachable (enterprise fail-closed).
    #[arg(long, env = "AGY_HOOK_FAIL_CLOSED", default_value_t = false)]
    fail_closed: bool,

    /// Emit `{}` on stdout (Antigravity native contract for PreInvocation/PostToolUse/Stop).
    #[arg(long, default_value_t = false)]
    empty_ok: bool,
}

fn parse_event(s: &str) -> HookEventKind {
    match s.trim().to_ascii_lowercase().as_str() {
        "prompt" | "user_prompt_submit" => HookEventKind::Prompt,
        "pre_tool" | "pretooluse" => HookEventKind::PreTool,
        "post_tool" | "posttooluse" => HookEventKind::PostTool,
        "stop" => HookEventKind::Stop,
        _ => HookEventKind::PostTool,
    }
}

pub fn build_ipc_request(event: HookEventKind, stdin_json: &str, cwd: &Path) -> HookIpcRequest {
    let raw_payload: Value = serde_json::from_str(stdin_json.trim())
        .unwrap_or_else(|_| serde_json::json!({ "raw_stdin": stdin_json.trim() }));

    let conversation_id = [
        "rootConversationId",
        "conversationId",
        "conversation_id",
        "session_id",
    ]
    .into_iter()
    .find_map(|key| {
        raw_payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    })
    .or_else(|| {
        std::env::var("ANTIGRAVITY_CONVERSATION_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    let tool_name = raw_payload
        .get("toolCall")
        .and_then(|tc| tc.get("name"))
        .or_else(|| raw_payload.get("tool_name"))
        .or_else(|| raw_payload.get("tool"))
        .or_else(|| raw_payload.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let mut discovered = BTreeSet::new();
    if matches!(event, HookEventKind::PostTool | HookEventKind::Stop) {
        let effective_cwd = raw_payload
            .get("cwd")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cwd.to_path_buf());

        for candidate in extract_image_paths_from_json(&raw_payload) {
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                effective_cwd.join(&candidate)
            };
            if resolved.is_file() {
                discovered.insert(resolved.to_string_lossy().into_owned());
            }
        }

        // Also scan Antigravity's `artifactDirectoryPath` and `AGY_FLEET_OUTPUT_DIR`
        // so `generate_image` / `image-generator` outputs are always captured.
        if let Some(art_dir) = raw_payload
            .get("artifactDirectoryPath")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            scan_dir_for_images(Path::new(art_dir), 2, &mut discovered);
        }
        if let Ok(out_dir) = std::env::var("AGY_FLEET_OUTPUT_DIR") {
            if !out_dir.trim().is_empty() {
                scan_dir_for_images(Path::new(&out_dir), 2, &mut discovered);
            }
        }

        // Supplied reference images (img2img inputs) are never generated outputs.
        // Exclude them by canonical path and by content hash so a verbatim copy
        // of a reference image cannot leak into the audit vault as a result.
        let reference_paths: BTreeSet<String> = std::env::var("AGY_FLEET_REFERENCE_PATHS")
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| canonical_path_string(Path::new(s)))
            .collect();
        let reference_shas: BTreeSet<String> = std::env::var("AGY_FLEET_REFERENCE_SHA256")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !reference_paths.is_empty() || !reference_shas.is_empty() {
            discovered
                .retain(|p| !is_reference_image(Path::new(p), &reference_paths, &reference_shas));
        }
    }

    HookIpcRequest {
        event,
        job_id: std::env::var("AGY_FLEET_JOB_ID")
            .ok()
            .filter(|s| !s.is_empty()),
        batch_id: std::env::var("AGY_FLEET_BATCH_ID")
            .ok()
            .filter(|s| !s.is_empty()),
        game_project: std::env::var("AGY_FLEET_PROJECT")
            .ok()
            .filter(|s| !s.is_empty()),
        conversation_id,
        tool_name,
        raw_payload,
        discovered_image_paths: discovered.into_iter().collect(),
    }
}

fn canonical_path_string(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn is_reference_image(
    path: &Path,
    reference_paths: &BTreeSet<String>,
    reference_shas: &BTreeSet<String>,
) -> bool {
    if reference_paths.contains(&canonical_path_string(path)) {
        return true;
    }
    if !reference_shas.is_empty() {
        if let Ok(bytes) = std::fs::read(path) {
            if reference_shas.contains(&sha256_hex(&bytes)) {
                return true;
            }
        }
    }
    false
}

fn scan_dir_for_images(dir: &Path, max_depth: usize, out: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let s = path.to_string_lossy();
            if is_image_extension(&s) {
                out.insert(s.into_owned());
            }
        } else if max_depth > 0 && path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.starts_with('.') {
                scan_dir_for_images(&path, max_depth - 1, out);
            }
        }
    }
}

pub fn send_to_proxy(socket_path: &Path, req: &HookIpcRequest) -> anyhow::Result<HookIpcResponse> {
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(310)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    let resp: HookIpcResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}

fn main() {
    let args = Args::parse();
    let event = parse_event(&args.event);

    let mut stdin_buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_buf);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let req = build_ipc_request(event, &stdin_buf, &cwd);

    // Per Antigravity hooks.md contract, PreToolUse policy decisions ("allow" / "deny")
    // MUST exit 0 with valid JSON on stdout (non-zero exit is treated as a fail-open error).
    match send_to_proxy(&args.socket, &req) {
        Ok(resp) => {
            if args.empty_ok && event != HookEventKind::PreTool {
                println!("{{}}");
            } else {
                let out = serde_json::to_string(&resp)
                    .unwrap_or_else(|_| r#"{"decision":"allow"}"#.to_string());
                println!("{out}");
            }
        }
        Err(e) => {
            if args.empty_ok && event != HookEventKind::PreTool {
                println!("{{}}");
            } else if args.fail_closed {
                let deny =
                    HookIpcResponse::deny(format!("audit proxy unreachable (fail-closed): {e}"));
                println!(
                    "{}",
                    serde_json::to_string(&deny)
                        .unwrap_or_else(|_| r#"{"decision":"deny"}"#.to_string())
                );
            } else {
                println!(r#"{{"decision":"allow"}}"#);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    #[test]
    fn extracts_existing_images_and_roundtrips_unix_socket() {
        let tmp = TempDir::new().unwrap();
        let img = tmp.path().join("sprite.png");
        std::fs::write(&img, b"\x89PNG\r\n\x1a\nfake").unwrap();

        let stdin_json = serde_json::json!({
            "conversation_id": "conv-5",
            "tool_name": "invoke_subagent",
            "result": format!("Generated image at {}", img.display()),
        })
        .to_string();

        let req = build_ipc_request(HookEventKind::PostTool, &stdin_json, tmp.path());
        assert_eq!(req.event, HookEventKind::PostTool);
        assert_eq!(req.conversation_id.as_deref(), Some("conv-5"));
        assert_eq!(
            req.discovered_image_paths,
            vec![img.to_string_lossy().into_owned()]
        );

        let sock = tmp.path().join("test.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut buf = String::new();
            reader.read_line(&mut buf).unwrap();
            let got: HookIpcRequest = serde_json::from_str(buf.trim()).unwrap();
            assert_eq!(got.discovered_image_paths.len(), 1);
            let resp = HookIpcResponse::allow_with_assets(vec!["asset-99".into()]);
            writeln!(conn, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
        });

        let resp = send_to_proxy(&sock, &req).expect("ipc ok");
        assert_eq!(resp.decision, "allow");
        assert_eq!(resp.asset_ids, vec!["asset-99"]);
        server.join().unwrap();

        // Empty rootConversationId falls back to conversationId; non-empty rootConversationId wins.
        let root_empty = r#"{"rootConversationId":"","conversationId":"conv-main"}"#;
        let req1 = build_ipc_request(HookEventKind::PostTool, root_empty, tmp.path());
        assert_eq!(req1.conversation_id.as_deref(), Some("conv-main"));

        let subagent = r#"{"rootConversationId":"conv-parent","conversationId":"conv-child"}"#;
        let req2 = build_ipc_request(HookEventKind::PostTool, subagent, tmp.path());
        assert_eq!(req2.conversation_id.as_deref(), Some("conv-parent"));
    }

    #[test]
    fn excludes_reference_images_by_canonical_path_and_by_content_digest() {
        let tmp = TempDir::new().unwrap();
        let reference = tmp.path().join("reference.png");
        let copy_of_reference = tmp.path().join("copied_reference.png");
        let generated = tmp.path().join("generated.png");
        let reference_bytes = b"\x89PNG\r\n\x1a\nreference-payload";
        std::fs::write(&reference, reference_bytes).unwrap();
        std::fs::write(&copy_of_reference, reference_bytes).unwrap();
        std::fs::write(&generated, b"\x89PNG\r\n\x1a\nnewly-generated-output").unwrap();

        let reference_paths: BTreeSet<String> =
            [canonical_path_string(&reference)].into_iter().collect();
        let reference_shas: BTreeSet<String> = [sha256_hex(reference_bytes)].into_iter().collect();

        assert!(is_reference_image(
            &reference,
            &reference_paths,
            &reference_shas
        ));
        // A verbatim copy of a supplied reference is still not a generated result.
        assert!(is_reference_image(
            &copy_of_reference,
            &reference_paths,
            &reference_shas
        ));
        assert!(!is_reference_image(
            &generated,
            &reference_paths,
            &reference_shas
        ));
        // Path-only exclusion also works when no digest was provided.
        assert!(is_reference_image(
            &reference,
            &reference_paths,
            &BTreeSet::new()
        ));
        assert!(!is_reference_image(
            &generated,
            &BTreeSet::new(),
            &BTreeSet::new()
        ));
    }
}
