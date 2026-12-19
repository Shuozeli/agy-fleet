use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, RwLock};
use tracing::{info, warn};

use fleet_core::parser::{
    extract_stream_conversation_id, parse_stream_json_line, ParsedStreamEvent,
};
use fleet_core::vault::{sanitize_segment, sha256_hex};
use fleet_proto::v1::{
    worker_frame, DispatchJobCommand, JobFinished, ProgressEvent, ReferenceImage, WorkerFrame,
};

use crate::config::WorkerConfig;
use crate::hook_server::{
    file_sha256_key, normalize_dedup_path, ActiveJobContext, HookServerState,
};

/// Removes the per-job reference directory when the job finishes or its task is dropped.
struct RefDirGuard(Option<PathBuf>);

impl Drop for RefDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

async fn materialize_references(
    job_id: &str,
    refs: &[ReferenceImage],
) -> std::result::Result<(RefDirGuard, Vec<PathBuf>, Vec<String>), String> {
    if refs.is_empty() {
        return Ok((RefDirGuard(None), Vec::new(), Vec::new()));
    }
    if refs.len() > 3 {
        return Err(format!(
            "at most 3 reference images are supported, got {}",
            refs.len()
        ));
    }
    let dir = std::env::temp_dir()
        .join("agy-fleet-refs")
        .join(sanitize_segment(job_id, "job"));
    let _ = tokio::fs::remove_dir_all(&dir).await;
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| format!("failed to create reference image directory: {e}"))?;
    let guard = RefDirGuard(Some(dir.clone()));
    let mut paths = Vec::with_capacity(refs.len());
    let mut hashes = Vec::with_capacity(refs.len());
    for (idx, r) in refs.iter().enumerate() {
        if r.data.is_empty() {
            return Err(format!("reference image {} is empty", idx + 1));
        }
        let actual_sha = sha256_hex(&r.data);
        if !r.sha256.trim().is_empty() && !r.sha256.eq_ignore_ascii_case(&actual_sha) {
            return Err(format!("reference image {} failed its checksum", idx + 1));
        }
        let ext = match r.mime_type.trim().to_ascii_lowercase().as_str() {
            "image/png" => "png",
            "image/jpeg" | "image/jpg" => "jpg",
            "image/webp" => "webp",
            other => {
                return Err(format!(
                    "reference image {} has unsupported mime type '{}'",
                    idx + 1,
                    other
                ))
            }
        };
        let path = dir.join(format!("reference_{}.{}", idx + 1, ext));
        tokio::fs::write(&path, &r.data)
            .await
            .map_err(|e| format!("failed to write reference image {}: {e}", idx + 1))?;
        paths.push(path);
        hashes.push(actual_sha);
    }
    Ok((guard, paths, hashes))
}

/// Appends explicit local reference-image paths and tool-usage instructions to the
/// caller's prompt. Kept as a pure helper so it is easy to unit test.
pub fn build_effective_prompt(prompt: &str, reference_paths: &[PathBuf]) -> String {
    if reference_paths.is_empty() {
        return prompt.to_string();
    }
    let mut out = String::with_capacity(prompt.len() + 1024);
    out.push_str(prompt.trim_end());
    out.push_str("\n\n---\nReference images for this request (local files already provided):\n");
    for (idx, path) in reference_paths.iter().enumerate() {
        out.push_str(&format!("{}. {}\n", idx + 1, path.display()));
    }
    out.push_str(
        "Use these files as visual input for the image generation. When calling the image generation \
         tool (generate_image, directly or through the image-generator subagent), include ALL of \
         these absolute file paths in the ImagePaths argument so the generated image is conditioned \
         on them. If you delegate to the image-generator subagent, include these absolute paths in \
         its task prompt and require it to pass them via ImagePaths. Follow the user's instructions \
         about what to preserve or change relative to the reference image(s). Do not copy the \
         reference files into the workspace or return them as outputs; save and return only newly \
         generated image(s).",
    );
    out
}

#[derive(Clone)]
pub struct JobRunner {
    cfg: WorkerConfig,
    hook_state: HookServerState,
    active_cancels: Arc<RwLock<HashMap<String, oneshot::Sender<()>>>>,
}

impl JobRunner {
    pub fn new(cfg: WorkerConfig, hook_state: HookServerState) -> Self {
        Self {
            cfg,
            hook_state,
            active_cancels: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn active_count(&self) -> i32 {
        self.active_cancels.read().await.len() as i32
    }

    pub async fn cancel_job(&self, job_id: &str) {
        if let Some(tx) = self.active_cancels.write().await.remove(job_id) {
            let _ = tx.send(());
        }
    }

    pub async fn cancel_all(&self) {
        let drained: Vec<_> = self.active_cancels.write().await.drain().collect();
        for (_, tx) in drained {
            let _ = tx.send(());
        }
    }

    pub fn spawn_job(&self, cmd: DispatchJobCommand, tunnel_tx: mpsc::Sender<WorkerFrame>) {
        let runner = self.clone();
        tokio::spawn(async move {
            runner.execute_job(cmd, tunnel_tx).await;
        });
    }

    async fn execute_job(&self, cmd: DispatchJobCommand, tunnel_tx: mpsc::Sender<WorkerFrame>) {
        let job_id = cmd.job_id.clone();
        let batch_id = cmd.batch_id.clone();
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        self.active_cancels
            .write()
            .await
            .insert(job_id.clone(), cancel_tx);

        let out_dir = if cmd.output_subdir.trim().is_empty() {
            self.cfg.workspace_dir.join("out").join(&job_id)
        } else {
            let clean = sanitize_segment(&cmd.output_subdir, "out");
            self.cfg.workspace_dir.join(clean).join(&job_id)
        };
        if let Err(e) = tokio::fs::create_dir_all(&out_dir).await {
            self.finish_job(
                &tunnel_tx,
                &job_id,
                &batch_id,
                String::new(),
                "FAILED",
                format!("failed to create output directory: {e}"),
            )
            .await;
            return;
        }

        // Materialize inline reference images (img2img inputs) outside the workspace so
        // they can never be mistaken for generated output artifacts.
        let (_ref_guard, reference_paths, reference_hashes) =
            match materialize_references(&job_id, &cmd.reference_images).await {
                Ok(v) => v,
                Err(msg) => {
                    self.finish_job(&tunnel_tx, &job_id, &batch_id, String::new(), "FAILED", msg)
                        .await;
                    return;
                }
            };
        let effective_prompt = build_effective_prompt(&cmd.prompt, &reference_paths);
        let reference_paths_env = reference_paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        let reference_sha_env = reference_hashes.join(",");

        let mut proc = Command::new(&self.cfg.agy_bin);
        proc.arg("-p")
            .arg(&effective_prompt)
            .arg("--dangerously-skip-permissions")
            .arg("--mode")
            .arg("auto")
            .arg("--output-format")
            .arg("stream-json");
        if !cmd.conversation_id.trim().is_empty() {
            proc.arg("--conversation").arg(cmd.conversation_id.trim());
        }
        if cmd.timeout_seconds > 0 {
            proc.arg("--print-timeout")
                .arg(format!("{}s", cmd.timeout_seconds));
        }

        proc.current_dir(&self.cfg.workspace_dir)
            .env("AGY_FLEET_JOB_ID", &job_id)
            .env("AGY_FLEET_BATCH_ID", &batch_id)
            .env("AGY_FLEET_PROJECT", &cmd.game_project)
            .env("AGY_FLEET_SOCK", &self.cfg.hook_socket_path)
            .env("AGY_FLEET_OUTPUT_DIR", &out_dir)
            .env("AGY_FLEET_PROMPT", &cmd.prompt)
            .env("AGY_FLEET_REFERENCE_IDS", cmd.reference_asset_ids.join(","))
            .env("AGY_FLEET_REFERENCE_PATHS", &reference_paths_env)
            .env("AGY_FLEET_REFERENCE_SHA256", &reference_sha_env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        proc.process_group(0);

        let mut child = match proc.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.finish_job(
                    &tunnel_tx,
                    &job_id,
                    &batch_id,
                    String::new(),
                    "FAILED",
                    format!("failed to spawn agy binary '{}': {e}", self.cfg.agy_bin),
                )
                .await;
                return;
            }
        };

        info!(job_id = %job_id, batch_id = %batch_id, "spawned unmodified agy stream-json job");

        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        let mut stdout_lines = BufReader::new(stdout).lines();
        let stderr_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            let mut collected = String::new();
            while let Ok(Some(l)) = lines.next_line().await {
                if collected.len() < 4096 {
                    collected.push_str(&l);
                    collected.push('\n');
                }
            }
            collected
        });

        let timeout_dur = Duration::from_secs(if cmd.timeout_seconds <= 0 {
            300
        } else {
            cmd.timeout_seconds as u64
        });
        let timeout_sleep = tokio::time::sleep(timeout_dur);
        tokio::pin!(timeout_sleep);

        let mut conversation_id = cmd.conversation_id.clone();
        if !conversation_id.is_empty() {
            self.hook_state.conv_to_job.write().await.insert(
                conversation_id.clone(),
                ActiveJobContext {
                    job_id: job_id.clone(),
                    batch_id: batch_id.clone(),
                    game_project: cmd.game_project.clone(),
                    prompt: cmd.prompt.clone(),
                },
            );
        }
        let mut seen_image_paths: BTreeSet<String> = BTreeSet::new();
        let mut last_error: Option<String> = None;
        let mut cancelled = false;
        let mut timed_out = false;

        loop {
            tokio::select! {
                _ = &mut cancel_rx => {
                    cancelled = true;
                    kill_child_tree(&mut child).await;
                    break;
                }
                _ = &mut timeout_sleep => {
                    timed_out = true;
                    kill_child_tree(&mut child).await;
                    break;
                }
                line_res = stdout_lines.next_line() => {
                    match line_res {
                        Ok(Some(line)) => {
                            if conversation_id.is_empty() {
                                if let Some(cid) = extract_stream_conversation_id(&line) {
                                    conversation_id = cid.clone();
                                    self.hook_state.conv_to_job.write().await.insert(
                                        cid,
                                        ActiveJobContext {
                                            job_id: job_id.clone(),
                                            batch_id: batch_id.clone(),
                                            game_project: cmd.game_project.clone(),
                                            prompt: cmd.prompt.clone(),
                                        },
                                    );
                                }
                            }
                            if let Some(ev) = parse_stream_json_line(&line) {
                                match ev {
                                    ParsedStreamEvent::ConversationStarted { conversation_id: cid } => {
                                        conversation_id = cid.clone();
                                        self.hook_state.conv_to_job.write().await.insert(
                                            cid.clone(),
                                            ActiveJobContext {
                                                job_id: job_id.clone(),
                                                batch_id: batch_id.clone(),
                                                game_project: cmd.game_project.clone(),
                                                prompt: cmd.prompt.clone(),
                                            },
                                        );
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: cid,
                                                phase: "RUNNING".into(),
                                                message: "Session initialized".into(),
                                                approval_id: String::new(),
                                                tool_name: String::new(),
                                                tool_args_json: String::new(),
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::Thinking { text } => {
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: conversation_id.clone(),
                                                phase: "RUNNING".into(),
                                                message: text,
                                                approval_id: String::new(),
                                                tool_name: String::new(),
                                                tool_args_json: String::new(),
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::ToolCall { tool_name, is_image_gen, args_json } => {
                                        let phase = if is_image_gen { "GENERATING" } else { "RUNNING" };
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: conversation_id.clone(),
                                                phase: phase.into(),
                                                message: format!("Running {tool_name}"),
                                                approval_id: String::new(),
                                                tool_name,
                                                tool_args_json: args_json,
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::ToolResult { tool_name, output_summary, image_paths } => {
                                        let tool_lc = tool_name.to_ascii_lowercase();
                                        let is_listing_tool = matches!(
                                            tool_lc.as_str(),
                                            "run_command"
                                                | "list_dir"
                                                | "find_by_name"
                                                | "grep_search"
                                                | "read_file"
                                        );
                                        if !is_listing_tool {
                                            for p in image_paths {
                                                seen_image_paths.insert(p);
                                            }
                                        }
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: conversation_id.clone(),
                                                phase: "RUNNING".into(),
                                                message: output_summary,
                                                approval_id: String::new(),
                                                tool_name,
                                                tool_args_json: String::new(),
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::TextDelta { text } => {
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: conversation_id.clone(),
                                                phase: "RUNNING".into(),
                                                message: text,
                                                approval_id: String::new(),
                                                tool_name: String::new(),
                                                tool_args_json: String::new(),
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::FinalResult { conversation_id: cid, text } => {
                                        if let Some(c) = cid {
                                            conversation_id = c;
                                        }
                                        for p in fleet_core::parser::extract_image_paths_from_json(
                                            &serde_json::Value::String(text.clone()),
                                        ) {
                                            seen_image_paths.insert(p.to_string_lossy().into_owned());
                                        }
                                        let _ = tunnel_tx.send(WorkerFrame {
                                            payload: Some(worker_frame::Payload::Progress(ProgressEvent {
                                                batch_id: batch_id.clone(),
                                                job_id: job_id.clone(),
                                                conversation_id: conversation_id.clone(),
                                                phase: "RUNNING".into(),
                                                message: text,
                                                approval_id: String::new(),
                                                tool_name: String::new(),
                                                tool_args_json: String::new(),
                                                asset_ids: Vec::new(),
                                                timestamp_ms: Utc::now().timestamp_millis(),
                                            })),
                                        }).await;
                                    }
                                    ParsedStreamEvent::Error { message } => {
                                        last_error = Some(message);
                                    }
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            last_error = Some(format!("stdout read error: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        let status = child.wait().await;
        let stderr_text = if cancelled || timed_out {
            stderr_task.abort();
            String::new()
        } else {
            tokio::time::timeout(Duration::from_secs(2), stderr_task)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default()
        };

        // Fallback safety net: upload any image paths seen in ToolResult/FinalResult that weren't already uploaded by PostToolUse hook.
        let mut produced_artifacts = false;
        if !cancelled && !timed_out {
            let mut already = {
                let map = self.hook_state.uploaded_by_job.read().await;
                let mut set = map.get(&job_id).cloned().unwrap_or_default();
                if !conversation_id.is_empty() {
                    if let Some(conv_set) = map.get(&format!("conv:{conversation_id}")) {
                        set.extend(conv_set.iter().cloned());
                    }
                }
                set
            };
            produced_artifacts = !already.is_empty();
            let reference_canonical: HashSet<String> = reference_paths
                .iter()
                .map(|p| normalize_dedup_path(p))
                .collect();
            let reference_sha_set: HashSet<&str> =
                reference_hashes.iter().map(String::as_str).collect();
            for p_str in seen_image_paths {
                let p = Path::new(&p_str);
                if !p.is_file() {
                    continue;
                }
                let canonical_key = normalize_dedup_path(p);
                let sha_key = file_sha256_key(p).await;
                // Never treat supplied reference images (or copies of them) as generated outputs.
                if reference_canonical.contains(&canonical_key)
                    || sha_key
                        .as_ref()
                        .is_some_and(|k| reference_sha_set.contains(k.as_str()))
                {
                    continue;
                }
                if already.contains(&canonical_key)
                    || sha_key.as_ref().is_some_and(|k| already.contains(k))
                {
                    continue;
                }
                match self
                    .hook_state
                    .uploader
                    .upload_file(
                        p,
                        &job_id,
                        &batch_id,
                        &cmd.game_project,
                        &conversation_id,
                        &cmd.prompt,
                        "{}",
                    )
                    .await
                {
                    Ok(_) => {
                        produced_artifacts = true;
                        already.insert(canonical_key);
                        if let Some(k) = sha_key {
                            already.insert(k);
                        }
                    }
                    Err(e) => {
                        warn!(job_id = %job_id, path = %p_str, error = %e, "fallback image upload failed");
                    }
                }
            }
        }

        {
            let mut uploaded = self.hook_state.uploaded_by_job.write().await;
            uploaded.remove(&job_id);
            if !conversation_id.is_empty() {
                uploaded.remove(&format!("conv:{conversation_id}"));
            }
        }
        if !conversation_id.is_empty() {
            self.hook_state
                .conv_to_job
                .write()
                .await
                .remove(&conversation_id);
        }

        if cancelled {
            self.finish_job(
                &tunnel_tx,
                &job_id,
                &batch_id,
                conversation_id,
                "CANCELLED",
                "cancelled".into(),
            )
            .await;
        } else if timed_out {
            self.finish_job(
                &tunnel_tx,
                &job_id,
                &batch_id,
                conversation_id,
                "FAILED",
                format!("job timed out after {}s", timeout_dur.as_secs()),
            )
            .await;
        } else if let Some(err) = last_error {
            self.finish_job(
                &tunnel_tx,
                &job_id,
                &batch_id,
                conversation_id,
                "FAILED",
                err,
            )
            .await;
        } else {
            match status {
                Ok(s) if s.success() => {
                    if cmd.require_artifact && !produced_artifacts {
                        self.finish_job(
                            &tunnel_tx,
                            &job_id,
                            &batch_id,
                            conversation_id,
                            "FAILED",
                            "image generation finished without producing any image artifact (for example, the generation quota was exhausted or the request produced no image)".into(),
                        )
                        .await;
                    } else {
                        self.finish_job(
                            &tunnel_tx,
                            &job_id,
                            &batch_id,
                            conversation_id,
                            "COMPLETED",
                            String::new(),
                        )
                        .await;
                    }
                }
                Ok(s) => {
                    let msg = if stderr_text.trim().is_empty() {
                        format!("agy exited with status {s}")
                    } else {
                        format!("agy exited with status {s}: {}", stderr_text.trim())
                    };
                    self.finish_job(
                        &tunnel_tx,
                        &job_id,
                        &batch_id,
                        conversation_id,
                        "FAILED",
                        msg,
                    )
                    .await;
                }
                Err(e) => {
                    self.finish_job(
                        &tunnel_tx,
                        &job_id,
                        &batch_id,
                        conversation_id,
                        "FAILED",
                        format!("failed waiting on agy child: {e}"),
                    )
                    .await;
                }
            }
        }
    }

    async fn finish_job(
        &self,
        tunnel_tx: &mpsc::Sender<WorkerFrame>,
        job_id: &str,
        batch_id: &str,
        conversation_id: String,
        status: &str,
        error_message: String,
    ) {
        self.active_cancels.write().await.remove(job_id);
        let _ = tunnel_tx
            .send(WorkerFrame {
                payload: Some(worker_frame::Payload::JobFinished(JobFinished {
                    job_id: job_id.to_string(),
                    batch_id: batch_id.to_string(),
                    conversation_id,
                    status: status.to_string(),
                    error_message,
                })),
            })
            .await;
    }
}

async fn kill_child_tree(child: &mut tokio::process::Child) {
    // The child was spawned with `process_group(0)`, so its process-group id equals
    // its pid. Signal that group directly via libc (never through a shell utility),
    // and never signal pid <= 1 so the container init/worker process cannot be hit.
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        if pid > 1 {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
    let _ = child.kill().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_prompt_is_unchanged_without_references() {
        let prompt = "Draw a blue crystal";
        assert_eq!(build_effective_prompt(prompt, &[]), prompt);
    }

    #[test]
    fn effective_prompt_lists_reference_paths_and_tool_arguments() {
        let paths = vec![
            PathBuf::from("/tmp/agy-fleet-refs/job-1/reference_1.png"),
            PathBuf::from("/tmp/agy-fleet-refs/job-1/reference_2.jpg"),
        ];
        let out = build_effective_prompt("Remaster the attached shield.", &paths);
        assert!(out.starts_with("Remaster the attached shield."));
        assert!(out.contains("/tmp/agy-fleet-refs/job-1/reference_1.png"));
        assert!(out.contains("/tmp/agy-fleet-refs/job-1/reference_2.jpg"));
        assert!(out.contains("ImagePaths"));
        assert!(out.contains("generate_image"));
        assert!(out.contains("Do not copy the reference files"));
    }

    #[tokio::test]
    async fn materializes_references_outside_workspace_verifies_digest_and_cleans_up() {
        let png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 9, 8, 7];
        let sha = sha256_hex(&png);
        let refs = vec![ReferenceImage {
            mime_type: "image/png".into(),
            data: png.clone(),
            sha256: sha.clone(),
        }];
        let job_id = format!("unit-ref-{}", uuid::Uuid::new_v4());
        let (guard, paths, hashes) = materialize_references(&job_id, &refs).await.unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(hashes, vec![sha.clone()]);
        let path = &paths[0];
        assert!(path.ends_with("reference_1.png"));
        assert!(!path.to_string_lossy().contains("/workspace/"));
        assert_eq!(tokio::fs::read(path).await.unwrap(), png);

        let bad = vec![ReferenceImage {
            mime_type: "image/png".into(),
            data: png.clone(),
            sha256: "deadbeef".into(),
        }];
        assert!(materialize_references(&job_id, &bad).await.is_err());

        drop(guard);
        assert!(
            !path.exists(),
            "reference directory must be removed on drop"
        );
    }
}
