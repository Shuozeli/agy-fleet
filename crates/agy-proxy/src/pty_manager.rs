use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc;
use tracing::{info, warn};

use fleet_proto::v1::{pty_frame, worker_frame, PtyFrame, PtyInit, WorkerFrame};

struct ActivePty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

#[derive(Clone)]
pub struct PtyManager {
    agy_bin: String,
    workspace_dir: PathBuf,
    use_tmux: bool,
    command_override: Option<Vec<String>>,
    sessions: Arc<Mutex<HashMap<String, ActivePty>>>,
}

impl PtyManager {
    pub fn new(
        agy_bin: String,
        workspace_dir: PathBuf,
        use_tmux: bool,
        command_override: Option<Vec<String>>,
    ) -> Self {
        Self {
            agy_bin,
            workspace_dir,
            use_tmux,
            command_override,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn active_count(&self) -> i32 {
        self.sessions.lock().unwrap().len() as i32
    }

    pub fn handle_input_frame(&self, frame: PtyFrame, tunnel_tx: mpsc::Sender<WorkerFrame>) {
        let sid = frame.pty_session_id.clone();
        let Some(payload) = frame.payload else {
            return;
        };

        match payload {
            pty_frame::Payload::Init(init) => {
                if let Err(e) = self.spawn_session(&sid, init, tunnel_tx.clone()) {
                    warn!(pty_session_id = %sid, error = %e, "failed to spawn PTY session");
                    let _ = tunnel_tx.try_send(WorkerFrame {
                        payload: Some(worker_frame::Payload::PtyOutput(PtyFrame {
                            pty_session_id: sid,
                            payload: Some(pty_frame::Payload::Close(true)),
                        })),
                    });
                }
            }
            pty_frame::Payload::Data(bytes) => {
                let mut guard = self.sessions.lock().unwrap();
                if let Some(sess) = guard.get_mut(&sid) {
                    let _ = sess.writer.write_all(&bytes);
                    let _ = sess.writer.flush();
                }
            }
            pty_frame::Payload::Resize(size) => {
                let guard = self.sessions.lock().unwrap();
                if let Some(sess) = guard.get(&sid) {
                    let _ = sess.master.resize(PtySize {
                        rows: size.rows.clamp(2, 500) as u16,
                        cols: size.cols.clamp(10, 500) as u16,
                        pixel_width: 0,
                        pixel_height: 0,
                    });
                }
            }
            pty_frame::Payload::Close(true) => {
                self.close_session(&sid);
            }
            pty_frame::Payload::Close(false) => {}
        }
    }

    fn spawn_session(
        &self,
        sid: &str,
        init: PtyInit,
        tunnel_tx: mpsc::Sender<WorkerFrame>,
    ) -> anyhow::Result<()> {
        self.close_session(sid);

        let pty_system = native_pty_system();
        let pair = pty_system.openpty(PtySize {
            rows: if init.rows == 0 { 24 } else { init.rows as u16 },
            cols: if init.cols == 0 { 80 } else { init.cols as u16 },
            pixel_width: 0,
            pixel_height: 0,
        })?;

        let mut cmd = if let Some(override_cmd) = &self.command_override {
            let mut c = CommandBuilder::new(&override_cmd[0]);
            if override_cmd.len() > 1 {
                c.args(&override_cmd[1..]);
            }
            c
        } else if self.use_tmux && tmux_available() {
            let session_name = if init.session_name.trim().is_empty() {
                "agy-main".to_string()
            } else {
                init.session_name.trim().to_string()
            };
            let mut c = CommandBuilder::new("tmux");
            c.args(["new-session", "-A", "-s", &session_name, &self.agy_bin]);
            if !init.conversation_id.trim().is_empty() {
                c.args(["-r", init.conversation_id.trim()]);
            }
            c
        } else {
            let mut c = CommandBuilder::new(&self.agy_bin);
            if !init.conversation_id.trim().is_empty() {
                c.args(["-r", init.conversation_id.trim()]);
            }
            c
        };

        if self.workspace_dir.exists() {
            cmd.cwd(&self.workspace_dir);
        }

        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;

        {
            let mut guard = self.sessions.lock().unwrap();
            guard.insert(
                sid.to_string(),
                ActivePty {
                    master: pair.master,
                    writer,
                    child,
                },
            );
        }

        let sid_owned = sid.to_string();
        let sessions = Arc::clone(&self.sessions);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let frame = WorkerFrame {
                            payload: Some(worker_frame::Payload::PtyOutput(PtyFrame {
                                pty_session_id: sid_owned.clone(),
                                payload: Some(pty_frame::Payload::Data(buf[..n].to_vec())),
                            })),
                        };
                        if tunnel_tx.blocking_send(frame).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            sessions.lock().unwrap().remove(&sid_owned);
            let _ = tunnel_tx.blocking_send(WorkerFrame {
                payload: Some(worker_frame::Payload::PtyOutput(PtyFrame {
                    pty_session_id: sid_owned,
                    payload: Some(pty_frame::Payload::Close(true)),
                })),
            });
        });

        info!(pty_session_id = %sid, "started interactive PTY session");
        Ok(())
    }

    pub fn close_session(&self, sid: &str) {
        if let Some(mut sess) = self.sessions.lock().unwrap().remove(sid) {
            let _ = sess.child.kill();
        }
    }

    pub fn close_all(&self) {
        let drained: Vec<_> = self.sessions.lock().unwrap().drain().collect();
        for (_, mut sess) in drained {
            let _ = sess.child.kill();
        }
    }
}

fn tmux_available() -> bool {
    Command::new("tmux")
        .arg("-V")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
