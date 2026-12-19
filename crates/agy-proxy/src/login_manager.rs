use std::io::{Read, Write};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use tracing::{info, warn};

use fleet_core::parser::{
    extract_oauth_url, extract_signed_in_email, redact_sensitive, strip_ansi,
};
use fleet_proto::v1::{LoginChallenge, LoginResult};

struct ActiveLoginSession {
    login_session_id: String,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    pty_log: Arc<Mutex<String>>,
    last_output_at: Arc<Mutex<Instant>>,
    started_at: Instant,
    timeout: Duration,
}

#[derive(Clone)]
pub struct LoginManager {
    worker_id: String,
    employee_email: String,
    agy_bin: String,
    active: Arc<Mutex<Option<ActiveLoginSession>>>,
}

impl LoginManager {
    pub fn new(worker_id: String, employee_email: String, agy_bin: String) -> Self {
        Self {
            worker_id,
            employee_email,
            agy_bin,
            active: Arc::new(Mutex::new(None)),
        }
    }

    pub fn check_auth_info(&self) -> (String, Option<String>) {
        match Command::new(&self.agy_bin)
            .args(["login", "--status"])
            .output()
        {
            Ok(out) if out.status.success() => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let email = extract_signed_in_email(&combined);
                ("READY".to_string(), email)
            }
            _ => ("LOGGED_OUT".to_string(), None),
        }
    }

    pub fn check_auth_status(&self) -> String {
        self.check_auth_info().0
    }

    pub fn agy_version(&self) -> String {
        Command::new(&self.agy_bin)
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string())
    }

    pub async fn run_logout(&self) -> (bool, String) {
        self.abort_active_login();
        let bin = self.agy_bin.clone();
        tokio::task::spawn_blocking(move || match Command::new(&bin).arg("logout").output() {
            Ok(out) if out.status.success() => (true, "signed out cleanly".to_string()),
            Ok(out) => (
                false,
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ),
            Err(e) => (false, format!("failed to run agy logout: {e}")),
        })
        .await
        .unwrap_or_else(|e| (false, format!("logout task panicked: {e}")))
    }

    pub fn abort_active_login(&self) {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut sess) = guard.take() {
            let _ = sess.child.kill();
            let _ = sess.child.wait();
        }
    }

    /// Spawns `agy login --no-browser` in a PTY and returns the official OAuth URL once printed.
    /// Keeps the live PTY output buffered so post-code Workspace quota / tier / project prompts
    /// can be answered interactively via subsequent `submit_login_code` calls.
    pub async fn start_login(
        &self,
        login_session_id: String,
        timeout_seconds: i32,
    ) -> anyhow::Result<LoginChallenge> {
        self.abort_active_login();

        let bin = self.agy_bin.clone();
        let worker_id = self.worker_id.clone();
        let employee_email = self.employee_email.clone();
        let sid = login_session_id.clone();
        let active_arc = Arc::clone(&self.active);
        let timeout_secs = if timeout_seconds <= 0 {
            300
        } else {
            timeout_seconds.min(600)
        };

        tokio::task::spawn_blocking(move || -> anyhow::Result<LoginChallenge> {
            let pty_system = native_pty_system();
            let pair = pty_system.openpty(PtySize {
                rows: 30,
                cols: 120,
                pixel_width: 0,
                pixel_height: 0,
            })?;

            let mut cmd = CommandBuilder::new(&bin);
            cmd.args(["login", "--no-browser"]);

            let mut child = pair.slave.spawn_command(cmd)?;
            drop(pair.slave);

            let mut reader = pair.master.try_clone_reader()?;
            let writer = pair.master.take_writer()?;

            let pty_log = Arc::new(Mutex::new(String::new()));
            let last_output_at = Arc::new(Mutex::new(Instant::now()));
            let log_clone = Arc::clone(&pty_log);
            let ts_clone = Arc::clone(&last_output_at);

            let (url_tx, url_rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                let mut acc = String::new();
                let mut sent_url = false;
                let mut buf = [0u8; 2048];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = String::from_utf8_lossy(&buf[..n]);
                            {
                                let mut g = log_clone.lock().unwrap();
                                g.push_str(&chunk);
                                // Keep bounded buffer (last 32 KiB)
                                if g.len() > 32 * 1024 {
                                    let drain_to = g.len() - 16 * 1024;
                                    let safe_idx = g
                                        .char_indices()
                                        .find(|(idx, _)| *idx >= drain_to)
                                        .map(|(idx, _)| idx)
                                        .unwrap_or(0);
                                    g.drain(..safe_idx);
                                }
                            }
                            *ts_clone.lock().unwrap() = Instant::now();

                            if !sent_url {
                                acc.push_str(&chunk);
                                if let Some(url) = extract_oauth_url(&acc) {
                                    let _ = url_tx.send(url);
                                    sent_url = true;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            let auth_url = match url_rx.recv_timeout(Duration::from_secs(15)) {
                Ok(url) => url,
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    anyhow::bail!(
                        "timed out waiting for `agy login --no-browser` to print OAuth URL"
                    );
                }
            };

            let session = ActiveLoginSession {
                login_session_id: sid.clone(),
                writer,
                child,
                pty_log,
                last_output_at,
                started_at: Instant::now(),
                timeout: Duration::from_secs(timeout_secs as u64),
            };
            {
                let mut guard = active_arc.lock().unwrap();
                *guard = Some(session);
            }

            info!(worker_id = %worker_id, login_session_id = %sid, "captured OAuth sign-in URL");

            Ok(LoginChallenge {
                login_session_id: sid,
                worker_id,
                employee_email: employee_email.clone(),
                auth_url,
                instructions: format!(
                    "Sign in using your Google account ({employee_email}) and paste the authorization code. If your Workspace account prompts for a quota/tier or GCP project, answer the follow-up prompt."
                ),
                expires_in_seconds: timeout_secs,
            })
        })
        .await?
    }

    /// Writes either the initial OAuth authorization code OR a follow-up Workspace quota/tier/project
    /// reply (including special TUI key tokens `::ENTER::`, `::UP::`, `::DOWN::`, `::TAB::`, `::ESC::`)
    /// to the live login PTY.
    ///
    /// Returns:
    /// - `READY` (with `signed_in_email`) once `agy login` exits 0 and `agy login --status` succeeds.
    /// - `PROMPT_REQUIRED` (keeping the PTY session alive!) if `agy login` prints a follow-up interactive
    ///   prompt such as Workspace quota / billing tier / GCP project selection.
    /// - `FAILED` if the process exits non-zero or times out with no prompt.
    pub async fn submit_login_code(
        &self,
        login_session_id: String,
        authorization_code: String,
    ) -> LoginResult {
        let worker_id = self.worker_id.clone();
        let active_arc = Arc::clone(&self.active);
        let mgr = self.clone();
        let sid = login_session_id.clone();

        tokio::task::spawn_blocking(move || {
            let mut session = {
                let mut guard = active_arc.lock().unwrap();
                match guard.take() {
                    Some(s) if s.login_session_id == sid => s,
                    Some(other) => {
                        *guard = Some(other);
                        return LoginResult {
                            worker_id,
                            auth_status: "FAILED".into(),
                            message: "login_session_id mismatch or superseded".into(),
                            login_session_id: sid,
                            signed_in_email: String::new(),
                        };
                    }
                    None => {
                        return LoginResult {
                            worker_id,
                            auth_status: "FAILED".into(),
                            message: "no active login session on worker".into(),
                            login_session_id: sid,
                            signed_in_email: String::new(),
                        };
                    }
                }
            };

            if session.started_at.elapsed() > session.timeout {
                let _ = session.child.kill();
                let _ = session.child.wait();
                return LoginResult {
                    worker_id,
                    auth_status: "FAILED".into(),
                    message: "login session expired; start a new sign-in".into(),
                    login_session_id: sid,
                    signed_in_email: String::new(),
                };
            }

            // Clear prior screen snapshot so we capture only output produced by this step.
            {
                let mut g = session.pty_log.lock().unwrap();
                g.clear();
            }
            let send_time = Instant::now();
            *session.last_output_at.lock().unwrap() = send_time;

            let raw_trimmed = authorization_code.trim();
            let bytes_to_send: Vec<u8> = match raw_trimmed {
                "::ENTER::" => b"\r".to_vec(),
                "::UP::" => b"\x1b[A".to_vec(),
                "::DOWN::" => b"\x1b[B".to_vec(),
                "::LEFT::" => b"\x1b[D".to_vec(),
                "::RIGHT::" => b"\x1b[C".to_vec(),
                "::TAB::" => b"\t".to_vec(),
                "::ESC::" => b"\x1b".to_vec(),
                "::SPACE::" => b" ".to_vec(),
                other => format!("{other}\r").into_bytes(),
            };

            // Write input directly to PTY stdin without ever logging it.
            if let Err(e) = session
                .writer
                .write_all(&bytes_to_send)
                .and_then(|_| session.writer.flush())
            {
                let _ = session.child.kill();
                let _ = session.child.wait();
                warn!(worker_id = %worker_id, error = %e, "failed writing input to login PTY");
                return LoginResult {
                    worker_id,
                    auth_status: "FAILED".into(),
                    message: format!("failed writing to login PTY: {e}"),
                    login_session_id: sid,
                    signed_in_email: String::new(),
                };
            }

            let is_nav_key = matches!(
                raw_trimmed,
                "::UP::" | "::DOWN::" | "::LEFT::" | "::RIGHT::" | "::TAB::" | "::SPACE::"
            );
            let min_wait_before_prompt = if is_nav_key {
                Duration::from_millis(350)
            } else {
                Duration::from_millis(1800)
            };
            let quiet_settle = if is_nav_key {
                Duration::from_millis(250)
            } else {
                Duration::from_millis(1200)
            };
            let max_wait = Duration::from_secs(25);
            let deadline = Instant::now() + max_wait;

            let mut exited: Option<bool> = None;
            while Instant::now() < deadline {
                match session.child.try_wait() {
                    Ok(Some(status)) => {
                        exited = Some(status.success());
                        // Brief grace read for final PTY bytes
                        std::thread::sleep(Duration::from_millis(60));
                        break;
                    }
                    Ok(None) => {
                        if send_time.elapsed() >= min_wait_before_prompt {
                            let last_out = *session.last_output_at.lock().unwrap();
                            let current_clean = {
                                let raw = session.pty_log.lock().unwrap().clone();
                                clean_pty_prompt(&raw, raw_trimmed)
                            };
                            if !current_clean.is_empty() && last_out.elapsed() >= quiet_settle {
                                // `agy` is alive and waiting for interactive input (e.g. Workspace quota/tier/project).
                                // Keep the session alive in `active_arc`!
                                let mut guard = active_arc.lock().unwrap();
                                *guard = Some(session);
                                return LoginResult {
                                    worker_id,
                                    auth_status: "PROMPT_REQUIRED".into(),
                                    message: current_clean,
                                    login_session_id: sid,
                                    signed_in_email: String::new(),
                                };
                            }
                        }
                        std::thread::sleep(Duration::from_millis(80));
                    }
                    Err(_) => break,
                }
            }

            let final_output = {
                let raw = session.pty_log.lock().unwrap().clone();
                clean_pty_prompt(&raw, raw_trimmed)
            };

            if exited.is_none() {
                // Still running after max_wait; if there is any screen output, keep alive so user can respond.
                if !final_output.is_empty() {
                    let mut guard = active_arc.lock().unwrap();
                    *guard = Some(session);
                    return LoginResult {
                        worker_id,
                        auth_status: "PROMPT_REQUIRED".into(),
                        message: final_output,
                        login_session_id: sid,
                        signed_in_email: String::new(),
                    };
                }
                let _ = session.child.kill();
                let _ = session.child.wait();
            }

            let exited_ok = exited.unwrap_or(false);
            let (status_after, signed_in_email) = mgr.check_auth_info();
            if exited_ok && status_after == "READY" {
                info!(
                    worker_id = %worker_id,
                    signed_in_email = signed_in_email.as_deref().unwrap_or(""),
                    "employee agy login verified READY"
                );
                let msg = match &signed_in_email {
                    Some(email) => {
                        format!("authenticated as {email} (verified via `agy login --status`)")
                    }
                    None => "authenticated and verified via `agy login --status`".into(),
                };
                LoginResult {
                    worker_id,
                    auth_status: "READY".into(),
                    message: msg,
                    login_session_id: sid,
                    signed_in_email: signed_in_email.unwrap_or_default(),
                }
            } else {
                let detail = if final_output.is_empty() {
                    format!(
                        "login verification failed (process_ok={exited_ok}, status={status_after})"
                    )
                } else {
                    format!(
                        "login failed (process_ok={exited_ok}, status={status_after}): {final_output}"
                    )
                };
                LoginResult {
                    worker_id,
                    auth_status: "FAILED".into(),
                    message: detail,
                    login_session_id: sid,
                    signed_in_email: String::new(),
                }
            }
        })
        .await
        .unwrap_or_else(|e| LoginResult {
            worker_id: self.worker_id.clone(),
            auth_status: "FAILED".into(),
            message: format!("login task error: {e}"),
            login_session_id,
            signed_in_email: String::new(),
        })
    }
}

/// Strips ANSI escapes, normalizes CR/LF, and redacts any echoed OAuth authorization code.
fn clean_pty_prompt(raw: &str, submitted_input: &str) -> String {
    let no_ansi = strip_ansi(raw).replace("\r\n", "\n").replace('\r', "\n");
    let mut sanitized = redact_sensitive(&no_ansi);
    // Strip echoed authorization code if it was non-trivial (>= 8 chars) and not a special token.
    if submitted_input.len() >= 8 && !submitted_input.starts_with("::") {
        sanitized = sanitized.replace(submitted_input, "[REDACTED_INPUT]");
    }
    let lines: Vec<&str> = sanitized
        .lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.trim().is_empty() && l.trim() != "[REDACTED_INPUT]")
        .collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_mock_agy(dir: &std::path::Path) -> String {
        let script = dir.join("mock-agy.sh");
        let state = dir.join("auth_state");
        let body = format!(
            r#"#!/bin/sh
STATE="{state}"
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  if [ -f "$STATE" ]; then echo "Signed in as alice.real@gmail.com (Google OAuth)."; exit 0; else exit 1; fi
fi
if [ "$1" = "login" ] && [ "$2" = "--no-browser" ]; then
  echo "Open URL: https://accounts.google.com/o/oauth2/auth?state=unit123"
  printf "Paste authorization code: "
  read CODE
  CODE=$(printf '%s' "$CODE" | tr -d '\r')
  if [ "$CODE" = "GOOD-CODE-42" ]; then
    echo "ok" > "$STATE"
    echo "Signed in!"
    exit 0
  elif [ "$CODE" = "WORKSPACE-MULTI-STEP" ]; then
    echo "Select your Google Workspace quota plan:"
    echo "  1) Gemini Team Standard"
    echo "  2) Pay-As-You-Go (Google Cloud Project)"
    printf "Choice [1-2]: "
    read CHOICE
    CHOICE=$(printf '%s' "$CHOICE" | tr -d '\r')
    if [ "$CHOICE" = "2" ]; then
      printf "Enter Google Cloud Project ID: "
      read PROJ
      PROJ=$(printf '%s' "$PROJ" | tr -d '\r')
      if [ "$PROJ" = "studio-prod-123" ]; then
        echo "ok" > "$STATE"
        echo "Configured project $PROJ!"
        exit 0
      fi
    fi
    echo "Invalid selection"
    exit 1
  else
    echo "Invalid code"
    exit 1
  fi
fi
if [ "$1" = "logout" ]; then
  rm -f "$STATE"
  exit 0
fi
exit 0
"#,
            state = state.display()
        );
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn completes_no_browser_pty_login_and_logout_lifecycle() {
        let tmp = TempDir::new().unwrap();
        let bin = write_mock_agy(tmp.path());
        let mgr = LoginManager::new(
            "agy-worker-alice".into(),
            "alice@studio.example.com".into(),
            bin,
        );

        assert_eq!(mgr.check_auth_status(), "LOGGED_OUT");

        let challenge = mgr
            .start_login("sess-1".into(), 60)
            .await
            .expect("challenge");
        assert!(challenge
            .auth_url
            .starts_with("https://accounts.google.com/o/oauth2/auth"));

        let res = mgr
            .submit_login_code("sess-1".into(), "GOOD-CODE-42".into())
            .await;
        assert_eq!(res.auth_status, "READY");
        assert_eq!(res.signed_in_email, "alice.real@gmail.com");
        assert_eq!(mgr.check_auth_status(), "READY");

        let (ok, _) = mgr.run_logout().await;
        assert!(ok);
        assert_eq!(mgr.check_auth_status(), "LOGGED_OUT");

        // Invalid authorization code must fail cleanly without marking READY
        let _ch2 = mgr.start_login("sess-2".into(), 60).await.unwrap();
        let mismatch = mgr
            .submit_login_code("wrong-sess".into(), "GOOD-CODE-42".into())
            .await;
        assert_eq!(mismatch.auth_status, "FAILED");
        let bad_code = mgr
            .submit_login_code("sess-2".into(), "WRONG-CODE".into())
            .await;
        assert_eq!(bad_code.auth_status, "FAILED");
        assert_eq!(mgr.check_auth_status(), "LOGGED_OUT");
    }

    #[tokio::test]
    async fn handles_multi_step_workspace_quota_and_project_selection() {
        let tmp = TempDir::new().unwrap();
        let bin = write_mock_agy(tmp.path());
        let mgr = LoginManager::new("agy-worker-ws".into(), "ws@studio.example.com".into(), bin);

        let _ch = mgr.start_login("ws-sess".into(), 60).await.unwrap();

        // Step 1: submit OAuth code -> agy prompts for quota plan selection
        let step1 = mgr
            .submit_login_code("ws-sess".into(), "WORKSPACE-MULTI-STEP".into())
            .await;
        assert_eq!(step1.auth_status, "PROMPT_REQUIRED", "got: {step1:?}");
        assert!(step1.message.contains("Workspace quota plan"));
        assert!(!step1.message.contains("WORKSPACE-MULTI-STEP"));

        // Step 2: select option 2 -> agy prompts for GCP Project ID
        let step2 = mgr.submit_login_code("ws-sess".into(), "2".into()).await;
        assert_eq!(step2.auth_status, "PROMPT_REQUIRED", "got: {step2:?}");
        assert!(step2.message.contains("Google Cloud Project ID"));

        // Step 3: submit GCP Project ID -> completes READY!
        let step3 = mgr
            .submit_login_code("ws-sess".into(), "studio-prod-123".into())
            .await;
        assert_eq!(step3.auth_status, "READY", "got: {step3:?}");
        assert_eq!(step3.signed_in_email, "alice.real@gmail.com");
    }
}
