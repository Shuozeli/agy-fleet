use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use crossterm::terminal;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::metadata::MetadataValue;
use tonic::Request;

use fleet_proto::v1::audit_service_client::AuditServiceClient;
use fleet_proto::v1::auth_onboarding_service_client::AuthOnboardingServiceClient;
use fleet_proto::v1::image_gen_service_client::ImageGenServiceClient;
use fleet_proto::v1::terminal_service_client::TerminalServiceClient;
use fleet_proto::v1::{
    pty_frame, ApprovalDecision, AssetRef, AuditQuery, BatchRef, Empty, ImageBatchRequest,
    ImagePromptSpec, JobRef, LoginCodeSubmission, PtyFrame, PtyInit, ReviewAssetRequest,
};

#[derive(Parser, Debug)]
#[command(
    name = "fleetctl",
    about = "CLI for the Happy-style agy fleet proxy & central image-gen audit vault"
)]
pub struct Cli {
    /// FleetController gRPC address
    #[arg(
        long,
        global = true,
        env = "FLEET_CONTROLLER_ADDR",
        default_value = "http://127.0.0.1:8443"
    )]
    pub addr: String,

    /// Bearer JWT for Google Workspace / Studio auth
    #[arg(long, global = true, env = "FLEET_JWT")]
    pub token: Option<String>,

    /// Dev-mode employee email header (only accepted when controller runs with --allow-dev-headers)
    #[arg(long, global = true, env = "FLEET_EMPLOYEE_EMAIL")]
    pub email: Option<String>,

    /// Dev-mode role header (employee | reviewer | admin)
    #[arg(long, global = true, env = "FLEET_EMPLOYEE_ROLE")]
    pub role: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// List online/offline employee workers and auth states
    Ls,
    /// Self-service 3-step `agy login --no-browser` into your own worker container
    Login,
    /// Sign out your own worker container (`agy logout`)
    Logout,
    /// Submit 1 or more image-gen prompts to fan out on your own agy worker
    Submit {
        #[arg(long, default_value = "unassigned")]
        project: String,
        #[arg(long = "prompt", required = true)]
        prompts: Vec<String>,
        #[arg(long, default_value = "")]
        conversation: String,
        #[arg(long, default_value_t = 2)]
        max_parallel: i32,
        #[arg(long, default_value_t = 300)]
        timeout: i32,
        #[arg(long, default_value_t = false)]
        watch: bool,
    },
    /// Watch live progress events for a batch
    Watch { batch_id: String },
    /// Respond to a Happy-style PreToolUse approval request
    Approve {
        approval_id: String,
        #[arg(long, conflicts_with = "deny")]
        allow: bool,
        #[arg(long, conflicts_with = "allow")]
        deny: bool,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Cancel a queued or running job on your own worker
    Cancel { job_id: String },
    /// Attach interactively to your own worker's agy terminal (Ctrl+] to detach)
    Attach {
        #[arg(long, default_value = "agy-main")]
        session: String,
        #[arg(long, default_value = "")]
        conversation: String,
    },
    /// Query the central SQLite/file-vault audit log
    Audit {
        #[arg(long, default_value = "")]
        project: String,
        #[arg(long, default_value = "")]
        employee: String,
        #[arg(long, default_value = "")]
        status: String,
        #[arg(long, default_value = "")]
        search: String,
        #[arg(long, default_value_t = 25)]
        limit: i32,
    },
    /// Download an audited asset over gRPC
    Download {
        asset_id: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Approve or reject an audited asset (reviewer/admin only)
    Review {
        asset_id: String,
        #[arg(long, conflicts_with = "reject")]
        approve: bool,
        #[arg(long, conflicts_with = "approve")]
        reject: bool,
        #[arg(long, default_value = "")]
        note: String,
    },
}

fn attach_auth<T>(cli: &Cli, mut req: Request<T>) -> anyhow::Result<Request<T>> {
    if let Some(tok) = &cli.token {
        req.metadata_mut().insert(
            "authorization",
            MetadataValue::try_from(format!("Bearer {tok}"))?,
        );
    } else if let Some(email) = &cli.email {
        req.metadata_mut()
            .insert("x-employee-email", MetadataValue::try_from(email.as_str())?);
        if let Some(role) = &cli.role {
            req.metadata_mut()
                .insert("x-employee-role", MetadataValue::try_from(role.as_str())?);
        }
    }
    Ok(req)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Ls => {
            let mut client = AuditServiceClient::connect(cli.addr.clone()).await?;
            let resp = client
                .list_workers(attach_auth(&cli, Request::new(Empty {}))?)
                .await?
                .into_inner();
            println!(
                "{:<18} {:<26} {:<30} {:<8} {:<11} {:<5} AGY",
                "WORKER", "SEAT", "GOOGLE_ACCOUNT", "CONN", "AUTH", "SLOTS"
            );
            for w in resp.workers {
                let acct = if w.signed_in_email.is_empty() {
                    "-"
                } else {
                    &w.signed_in_email
                };
                println!(
                    "{:<18} {:<26} {:<30} {:<8} {:<11} {:<5} {}",
                    w.worker_id,
                    w.employee_email,
                    acct,
                    w.connection_state,
                    w.auth_status,
                    w.max_concurrency,
                    w.agy_version
                );
            }
        }
        Commands::Login => {
            let mut client = AuthOnboardingServiceClient::connect(cli.addr.clone()).await?;
            let challenge = client
                .start_worker_login(attach_auth(&cli, Request::new(Empty {}))?)
                .await?
                .into_inner();
            println!("Worker:   {}", challenge.worker_id);
            println!("Account:  {}", challenge.employee_email);
            println!("Sign-in:  {}", challenge.auth_url);
            println!("{}", challenge.instructions);
            let login_session_id = challenge.login_session_id;
            print!("Paste authorization code: ");
            io::stdout().flush()?;

            loop {
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                let trimmed = line.trim();
                let payload = if trimmed.is_empty() {
                    "::ENTER::".to_string()
                } else {
                    trimmed.to_string()
                };

                let res = client
                    .submit_login_code(attach_auth(
                        &cli,
                        Request::new(LoginCodeSubmission {
                            login_session_id: login_session_id.clone(),
                            authorization_code: payload,
                        }),
                    )?)
                    .await?
                    .into_inner();

                if res.auth_status == "PROMPT_REQUIRED" {
                    println!("\n--- Interactive prompt from agy ---\n{}\n-----------------------------------", res.message);
                    print!("Enter reply (or press Enter for default): ");
                    io::stdout().flush()?;
                    continue;
                }

                println!(
                    "Result: {} ({}){}",
                    res.auth_status,
                    res.message,
                    if res.signed_in_email.is_empty() {
                        String::new()
                    } else {
                        format!(" | Google Account: {}", res.signed_in_email)
                    }
                );
                break;
            }
        }
        Commands::Logout => {
            let mut client = AuthOnboardingServiceClient::connect(cli.addr.clone()).await?;
            client
                .logout_worker(attach_auth(&cli, Request::new(Empty {}))?)
                .await?;
            println!("Signed out worker cleanly.");
        }
        Commands::Submit {
            project,
            prompts,
            conversation,
            max_parallel,
            timeout,
            watch,
        } => {
            let mut client = ImageGenServiceClient::connect(cli.addr.clone()).await?;
            let specs = prompts
                .iter()
                .enumerate()
                .map(|(i, p)| ImagePromptSpec {
                    label: format!("variant_{}", i + 1),
                    prompt: p.clone(),
                    reference_asset_ids: Vec::new(),
                    output_subdir: String::new(),
                })
                .collect();

            let handle = client
                .submit_image_batch(attach_auth(
                    &cli,
                    Request::new(ImageBatchRequest {
                        game_project: project.clone(),
                        conversation_id: conversation.clone(),
                        prompts: specs,
                        max_parallel: *max_parallel,
                        timeout_seconds: *timeout,
                        tags: HashMap::new(),
                    }),
                )?)
                .await?
                .into_inner();
            println!(
                "Batch {} dispatched to {} ({} jobs)",
                handle.batch_id,
                handle.worker_id,
                handle.job_ids.len()
            );
            for j in &handle.job_ids {
                println!("  job: {j}");
            }
            if *watch {
                watch_batch(&cli, &handle.batch_id).await?;
            }
        }
        Commands::Watch { batch_id } => {
            watch_batch(&cli, batch_id).await?;
        }
        Commands::Approve {
            approval_id,
            allow,
            deny,
            reason,
        } => {
            let decision_allow = if *deny { false } else { *allow || !*deny };
            let mut client = ImageGenServiceClient::connect(cli.addr.clone()).await?;
            client
                .respond_approval(attach_auth(
                    &cli,
                    Request::new(ApprovalDecision {
                        approval_id: approval_id.clone(),
                        allow: decision_allow,
                        reason: reason.clone(),
                    }),
                )?)
                .await?;
            println!(
                "Sent {} decision for approval {}",
                if decision_allow { "ALLOW" } else { "DENY" },
                approval_id
            );
        }
        Commands::Cancel { job_id } => {
            let mut client = ImageGenServiceClient::connect(cli.addr.clone()).await?;
            let st = client
                .cancel_job(attach_auth(
                    &cli,
                    Request::new(JobRef {
                        job_id: job_id.clone(),
                    }),
                )?)
                .await?
                .into_inner();
            println!("Job {} -> {}", st.job_id, st.status);
        }
        Commands::Attach {
            session,
            conversation,
        } => {
            attach_pty(&cli, session, conversation).await?;
        }
        Commands::Audit {
            project,
            employee,
            status,
            search,
            limit,
        } => {
            let mut client = AuditServiceClient::connect(cli.addr.clone()).await?;
            let page = client
                .query_audit_log(attach_auth(
                    &cli,
                    Request::new(AuditQuery {
                        game_project: project.clone(),
                        employee_email: employee.clone(),
                        review_status: status.clone(),
                        search_prompt: search.clone(),
                        limit: *limit,
                        offset: 0,
                    }),
                )?)
                .await?
                .into_inner();
            println!(
                "Showing {} of {} audited assets:",
                page.assets.len(),
                page.total_count
            );
            for a in page.assets {
                println!(
                    "{}  [{}]  {}  {}x{}  {}  \"{}\"",
                    a.asset_id,
                    a.review_status,
                    a.game_project,
                    a.width,
                    a.height,
                    a.employee_email,
                    a.prompt_excerpt
                );
            }
        }
        Commands::Download { asset_id, output } => {
            let mut client = AuditServiceClient::connect(cli.addr.clone()).await?;
            let mut stream = client
                .download_asset(attach_auth(
                    &cli,
                    Request::new(AssetRef {
                        asset_id: asset_id.clone(),
                    }),
                )?)
                .await?
                .into_inner();
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?.data);
            }
            tokio::fs::write(output, &bytes).await?;
            println!("Saved {} bytes to {}", bytes.len(), output.display());
        }
        Commands::Review {
            asset_id,
            approve,
            reject,
            note,
        } => {
            let status = if *reject {
                "REJECTED"
            } else if *approve {
                "APPROVED"
            } else {
                anyhow::bail!("specify --approve or --reject");
            };
            let mut client = AuditServiceClient::connect(cli.addr.clone()).await?;
            let updated = client
                .review_asset(attach_auth(
                    &cli,
                    Request::new(ReviewAssetRequest {
                        asset_id: asset_id.clone(),
                        review_status: status.to_string(),
                        review_note: note.clone(),
                    }),
                )?)
                .await?
                .into_inner();
            println!(
                "Asset {} marked {} by {}",
                updated.asset_id, updated.review_status, updated.reviewed_by
            );
        }
    }

    Ok(())
}

async fn watch_batch(cli: &Cli, batch_id: &str) -> anyhow::Result<()> {
    let mut client = ImageGenServiceClient::connect(cli.addr.clone()).await?;
    let mut stream = client
        .watch_batch_progress(attach_auth(
            cli,
            Request::new(BatchRef {
                batch_id: batch_id.to_string(),
            }),
        )?)
        .await?
        .into_inner();

    while let Some(ev) = stream.next().await {
        let ev = ev?;
        println!(
            "[{}] job={} phase={} {}",
            ev.timestamp_ms,
            &ev.job_id[..ev.job_id.len().min(8)],
            ev.phase,
            ev.message
        );
        if !ev.approval_id.is_empty() {
            println!(
                "  >> approval required: run `fleetctl approve {} --allow` or `--deny`",
                ev.approval_id
            );
        }
        if !ev.asset_ids.is_empty() {
            println!("  >> audited assets: {:?}", ev.asset_ids);
        }
    }
    Ok(())
}

async fn attach_pty(cli: &Cli, session: &str, conversation: &str) -> anyhow::Result<()> {
    let mut client = TerminalServiceClient::connect(cli.addr.clone()).await?;
    let (tx, rx) = mpsc::channel::<PtyFrame>(64);
    let (cols, rows) = terminal::size().unwrap_or((100, 30));

    tx.send(PtyFrame {
        pty_session_id: String::new(),
        payload: Some(pty_frame::Payload::Init(PtyInit {
            session_name: session.to_string(),
            conversation_id: conversation.to_string(),
            cols: cols as u32,
            rows: rows as u32,
        })),
    })
    .await?;

    let mut out_stream = client
        .attach_terminal(attach_auth(cli, Request::new(ReceiverStream::new(rx)))?)
        .await?
        .into_inner();

    terminal::enable_raw_mode()?;
    let tx_in = tx.clone();
    std::thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = [0u8; 1024];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 {
                break;
            }
            // Ctrl+] (0x1d) cleanly detaches the local terminal while leaving tmux running.
            if buf[..n].contains(&0x1d) {
                let _ = tx_in.blocking_send(PtyFrame {
                    pty_session_id: String::new(),
                    payload: Some(pty_frame::Payload::Close(true)),
                });
                break;
            }
            if tx_in
                .blocking_send(PtyFrame {
                    pty_session_id: String::new(),
                    payload: Some(pty_frame::Payload::Data(buf[..n].to_vec())),
                })
                .is_err()
            {
                break;
            }
        }
    });

    let mut stdout = io::stdout();
    while let Some(frame) = out_stream.next().await {
        match frame?.payload {
            Some(pty_frame::Payload::Data(bytes)) => {
                stdout.write_all(&bytes)?;
                stdout.flush()?;
            }
            Some(pty_frame::Payload::Close(true)) => break,
            _ => {}
        }
    }

    terminal::disable_raw_mode()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_submit_and_review_commands() {
        let cli = Cli::parse_from([
            "fleetctl",
            "--addr",
            "http://127.0.0.1:8443",
            "--email",
            "alice@studio.example.com",
            "submit",
            "--project",
            "aurora",
            "--prompt",
            "knight sprite",
            "--prompt",
            "dragon boss",
            "--max-parallel",
            "2",
            "--watch",
        ]);
        match cli.command {
            Commands::Submit {
                project,
                prompts,
                max_parallel,
                watch,
                ..
            } => {
                assert_eq!(project, "aurora");
                assert_eq!(prompts.len(), 2);
                assert_eq!(max_parallel, 2);
                assert!(watch);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let rev = Cli::parse_from([
            "fleetctl",
            "review",
            "asset-123",
            "--approve",
            "--note",
            "great palette",
        ]);
        match rev.command {
            Commands::Review {
                asset_id,
                approve,
                reject,
                note,
            } => {
                assert_eq!(asset_id, "asset-123");
                assert!(approve);
                assert!(!reject);
                assert_eq!(note, "great palette");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
