mod ipc;
mod node;

use anyhow::{bail, Result};
use clap::{ArgAction, Parser, Subcommand};
use ipc::{send_ipc_request, serve_unix_ipc, IpcRequest};
use mesh_core::profile::{
    clear_profile_avatar, create_profile, delete_profile, list_profiles, resolve_profile_dir,
    set_profile_avatar_from_file, show_profile, ProfileSummary,
};
use node::{CliEvent, CliNode, NodeConfig, NodeStatus, PeerInfo};
use serde_json::Value;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tracing::{error, info};
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "aethermesh-cli",
    version,
    about = "Headless AetherMesh P2P node daemon & scriptable CLI for Linux x86-64 / aarch64"
)]
struct Cli {
    /// Persistent base data directory (identity.bin, mesh.db, profiles/<name>/, socket)
    #[arg(long, global = true, env = "AETHERMESH_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Named profile under <data-dir>/profiles/<name> (omit to use legacy root <data-dir>)
    #[arg(long, global = true, env = "AETHERMESH_PROFILE")]
    profile: Option<String>,

    /// Daemon UNIX socket path (default: <profile-dir>/aethermeshd.sock)
    #[arg(long, global = true, env = "AETHERMESH_SOCKET")]
    socket: Option<PathBuf>,

    /// Increase log verbosity (-v=debug, -vv=trace)
    #[arg(short = 'v', long = "verbose", global = true, action = ArgAction::Count)]
    verbose: u8,

    /// Explicit log level (error, warn, info, debug, trace); overrides AETHERMESH_LOG/RUST_LOG
    #[arg(long, global = true)]
    log_level: Option<String>,

    /// Also append verbose logs to this file
    #[arg(long, global = true, env = "AETHERMESH_LOG_FILE")]
    log_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run persistent headless AetherMesh node with local UNIX socket IPC
    Daemon {
        /// Human-readable node alias (persisted in <profile-dir>/alias.txt)
        #[arg(long)]
        alias: Option<String>,

        /// Ingest/update this profile's avatar image (PNG/JPEG/WebP) on startup
        #[arg(long)]
        avatar: Option<PathBuf>,

        /// QUIC UDP port (default: saved profile port, deterministic per-profile port, or 41777; 0 = ephemeral)
        #[arg(long, visible_alias = "quic-port")]
        port: Option<u16>,

        /// Enable embedded Tor v3 onion overlay (global NAT-free reachability)
        #[arg(long)]
        tor: bool,

        /// Enable embedded I2P garlic overlay
        #[arg(long)]
        i2p: bool,

        /// Enable Linux BlueZ BLE dual-role mesh
        #[arg(long)]
        ble: bool,

        /// Disable mDNS / UDP broadcast LAN discovery
        #[arg(long)]
        no_lan_discovery: bool,

        /// Auto-connect to peer on boot (ip[:port], aether://..., *.onion, *.b32.i2p)
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Append every received mesh event as NDJSON to this file
        #[arg(long)]
        events_log: Option<PathBuf>,
    },

    /// Send a broadcast or Noise-XX direct encrypted message through the running daemon
    Send {
        /// Direct message recipient (peer alias or hex NodeId prefix); omit for mesh broadcast
        #[arg(long)]
        to: Option<String>,

        /// Broadcast channel/room when --to is omitted
        #[arg(long, default_value = "nearby")]
        channel: String,

        /// Read message body from stdin
        #[arg(long)]
        stdin: bool,

        /// Emit machine-readable JSON on stdout
        #[arg(long)]
        json: bool,

        /// Message text (pass '-' or omit with piped stdin to read from stdin)
        message: Vec<String>,
    },

    /// Stream incoming messages (and optional mesh events) from the running daemon
    #[command(visible_aliases = ["recv", "watch"])]
    Listen {
        /// Emit one NDJSON object per line
        #[arg(long)]
        json: bool,

        /// Filter messages to a specific channel
        #[arg(long)]
        channel: Option<String>,

        /// Filter messages from a peer alias or hex NodeId prefix
        #[arg(long)]
        from: Option<String>,

        /// Exit 0 after receiving the first matching message
        #[arg(long)]
        once: bool,

        /// Exit with code 124 if no matching message arrives within this many seconds
        #[arg(long)]
        timeout: Option<u64>,

        /// Also output peer_updated, peer_lost, status, and overlay status events
        #[arg(long)]
        include_events: bool,
    },

    /// List currently known/connected peers
    Peers {
        #[arg(long)]
        json: bool,
    },

    /// Show daemon identity, QUIC port, LAN addresses, Tor onion, and link counts
    Status {
        #[arg(long)]
        json: bool,
    },

    /// Print this node's shareable aether:// invite URI
    Invite {
        /// Render a scannable Unicode QR code in the terminal alongside the URI
        #[arg(long)]
        qr: bool,
    },

    /// Connect the running daemon to a LAN IP[:port] or overlay peer URI
    Connect {
        /// Target ip[:port], aether://..., *.onion, or *.b32.i2p
        target: String,
    },

    /// Manage isolated local profiles and profile pictures (avatars)
    Profile {
        #[command(subcommand)]
        action: ProfileCommand,
    },

    /// Gracefully stop the running daemon
    Stop,

    /// Run a standalone embedded node reading lines from stdin and printing NDJSON events on stdout
    Stdio {
        #[arg(long)]
        alias: Option<String>,

        /// Ingest/update this profile's avatar image (PNG/JPEG/WebP) on startup
        #[arg(long)]
        avatar: Option<PathBuf>,

        /// QUIC UDP port (0 = ephemeral)
        #[arg(long, visible_alias = "quic-port")]
        port: Option<u16>,

        #[arg(long, default_value = "nearby")]
        channel: String,

        #[arg(long)]
        to: Option<String>,

        #[arg(long)]
        tor: bool,

        #[arg(long)]
        i2p: bool,

        #[arg(long)]
        ble: bool,

        #[arg(long)]
        no_lan_discovery: bool,

        #[arg(long = "peer")]
        peers: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// List all local profiles under <data-dir>/profiles/ (plus legacy default if present)
    List {
        /// Emit machine-readable JSON array
        #[arg(long)]
        json: bool,
    },

    /// Create a new named profile with an isolated identity, SQLite store, and optional avatar
    Create {
        /// Safe profile slug ([a-zA-Z0-9_-]{1,48})
        name: String,

        /// Initial human-readable alias (defaults to profile name)
        #[arg(long)]
        alias: Option<String>,

        /// Initial profile picture (PNG, JPEG, or WebP)
        #[arg(long)]
        avatar: Option<PathBuf>,

        /// Saved QUIC UDP port for this profile (0 = ephemeral)
        #[arg(long)]
        quic_port: Option<u16>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Show details for a named profile (or active --profile / legacy default)
    Show {
        /// Profile name (omit to inspect --profile or legacy default data-dir)
        name: Option<String>,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,

        /// Render a scannable Unicode QR code of this profile's invite URI
        #[arg(long)]
        qr: bool,
    },

    /// Set or replace the avatar image for --profile (or legacy default profile)
    SetAvatar {
        /// Path to PNG, JPEG, or WebP image file
        path: PathBuf,

        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Remove the avatar image for --profile (or legacy default profile)
    ClearAvatar {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Permanently delete a named profile and its local keys/database
    Delete {
        /// Profile name to delete
        name: String,

        /// Confirm permanent deletion
        #[arg(long)]
        yes: bool,
    },
}

fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("aethermesh");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("aethermesh")
}

fn init_logging(verbose: u8, log_level: Option<&str>, log_file: Option<&Path>) -> Result<()> {
    let directive = if let Some(lvl) = log_level {
        lvl.to_string()
    } else if verbose >= 2 {
        "trace".to_string()
    } else if verbose == 1 {
        "debug".to_string()
    } else if let Ok(env_val) = std::env::var("AETHERMESH_LOG") {
        env_val
    } else if let Ok(env_val) = std::env::var("RUST_LOG") {
        env_val
    } else {
        "info".to_string()
    };

    let filter = EnvFilter::try_new(&directive)
        .or_else(|_| EnvFilter::try_new("info"))
        .expect("valid default filter");

    if let Some(path) = log_file {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let writer = io::stderr.and(std::sync::Mutex::new(file));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .with_target(true)
            .with_ansi(false)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stderr)
            .with_target(true)
            .init();
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_logging(
        cli.verbose,
        cli.log_level.as_deref(),
        cli.log_file.as_deref(),
    )?;

    let base_data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let profile_name = cli.profile.clone();
    let data_dir = resolve_profile_dir(&base_data_dir, profile_name.as_deref())?;
    let socket_path = cli
        .socket
        .unwrap_or_else(|| data_dir.join("aethermeshd.sock"));

    match cli.command {
        Command::Daemon {
            alias,
            avatar,
            port,
            tor,
            i2p,
            ble,
            no_lan_discovery,
            peers,
            events_log,
        } => {
            let node = CliNode::start(NodeConfig {
                data_dir: data_dir.clone(),
                profile: profile_name,
                alias,
                avatar_path: avatar,
                quic_port: port,
                enable_tor: tor,
                enable_i2p: i2p,
                enable_ble: ble,
                enable_lan_discovery: !no_lan_discovery,
                initial_peers: peers,
            })
            .await?;

            if let Some(log_path) = events_log {
                if let Some(parent) = log_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut rx = node.subscribe();
                tokio::spawn(async move {
                    while let Ok(ev) = rx.recv().await {
                        if let Ok(line) = serde_json::to_string(&ev) {
                            if let Ok(mut f) = std::fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&log_path)
                            {
                                let _ = writeln!(f, "{line}");
                            }
                        }
                    }
                });
            }

            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let ipc_node = node.clone();
            let ipc_sock = socket_path.clone();
            let ipc_task = tokio::spawn(async move {
                if let Err(err) = serve_unix_ipc(&ipc_sock, ipc_node, stop_tx).await {
                    error!(error = %err, "IPC server terminated");
                }
            });

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Received Ctrl-C; shutting down daemon");
                }
                _ = stop_rx => {
                    info!("Received IPC stop command; shutting down daemon");
                }
            }

            node.shutdown();
            ipc_task.abort();
            let _ = std::fs::remove_file(&socket_path);
            Ok(())
        }

        Command::Send {
            to,
            channel,
            stdin,
            json,
            message,
        } => {
            let text = read_message_text(&message, stdin)?;
            let data =
                send_ipc_request(&socket_path, &IpcRequest::Send { to, channel, text }).await?;
            if json {
                println!("{}", serde_json::to_string(&data)?);
            } else {
                println!(
                    "sent ({}) -> {} ({} bytes)",
                    data["mode"].as_str().unwrap_or("?"),
                    data["target"].as_str().unwrap_or("?"),
                    data["bytes"].as_u64().unwrap_or(0)
                );
            }
            Ok(())
        }

        Command::Listen {
            json,
            channel,
            from,
            once,
            timeout,
            include_events,
        } => {
            #[cfg(unix)]
            {
                let mut lines = ipc::stream_ipc_events(&socket_path, include_events).await?;
                let deadline =
                    timeout.map(|s| tokio::time::Instant::now() + Duration::from_secs(s));
                loop {
                    let next = if let Some(dl) = deadline {
                        match tokio::time::timeout_at(dl, lines.next_line()).await {
                            Ok(res) => res?,
                            Err(_) => std::process::exit(124),
                        }
                    } else {
                        lines.next_line().await?
                    };
                    let Some(line) = next else { break };
                    let Ok(ev) = serde_json::from_str::<CliEvent>(&line) else {
                        continue;
                    };
                    if !event_matches(&ev, channel.as_deref(), from.as_deref(), include_events) {
                        continue;
                    }
                    print_event(&ev, json)?;
                    if once && matches!(ev, CliEvent::Message { .. }) {
                        break;
                    }
                }
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = (json, channel, from, once, timeout, include_events);
                bail!("`listen` requires Unix daemon IPC; use `aethermesh-cli stdio`")
            }
        }

        Command::Peers { json } => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Peers).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let peers: Vec<PeerInfo> = serde_json::from_value(data)?;
                if peers.is_empty() {
                    println!("No peers connected.");
                } else {
                    for p in peers {
                        let av = p
                            .avatar_hash
                            .as_deref()
                            .map(|h| &h[..h.len().min(8)])
                            .unwrap_or("-");
                        println!(
                            "{}  {}  tier={}  noise={}  avatar={}  onion={}",
                            &p.id[..12],
                            p.alias,
                            p.link_tier,
                            if p.noise_ready { "ready" } else { "pending" },
                            av,
                            p.onion_address.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
            Ok(())
        }

        Command::Status { json } => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Status).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                let st: NodeStatus = serde_json::from_value(data)?;
                println!("node_id:   {}", st.node_id);
                if let Some(prof) = &st.profile {
                    println!("profile:   {prof}");
                }
                println!("alias:     {}", st.alias);
                println!("quic_port: {}", st.quic_port);
                println!("lan_addrs: {}", st.lan_addrs.join(", "));
                if let Some(hash) = &st.avatar_hash {
                    println!("avatar:    {}", &hash[..hash.len().min(16)]);
                } else {
                    println!("avatar:    -");
                }
                println!(
                    "peers:     {} (lan={} p2p={} tor={} i2p={} queued={})",
                    st.peers,
                    st.lan_links,
                    st.direct_wifi_links,
                    st.tor_links,
                    st.garlic_links,
                    st.queued
                );
                if st.tor_enabled {
                    println!(
                        "tor:       ready={} onion={}",
                        st.tor_ready,
                        st.onion_address.as_deref().unwrap_or("-")
                    );
                }
                println!("invite:    {}", st.invite_uri);
            }
            Ok(())
        }

        Command::Invite { qr } => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Invite).await?;
            let uri = data["uri"].as_str().unwrap_or_default();
            if qr {
                println!("{}", render_terminal_qr(uri)?);
            }
            println!("{uri}");
            Ok(())
        }

        Command::Connect { target } => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Connect { target }).await?;
            println!("{}", data["detail"].as_str().unwrap_or("connected"));
            Ok(())
        }

        Command::Profile { action } => match action {
            ProfileCommand::List { json } => {
                let profiles = list_profiles(&base_data_dir)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&profiles)?);
                } else if profiles.is_empty() {
                    println!("No profiles found in {}.", base_data_dir.display());
                } else {
                    for p in profiles {
                        print_profile_row(&p);
                    }
                }
                Ok(())
            }
            ProfileCommand::Create {
                name,
                alias,
                avatar,
                quic_port,
                json,
            } => {
                let created = create_profile(
                    &base_data_dir,
                    &name,
                    alias.as_deref(),
                    avatar.as_deref(),
                    quic_port,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&created)?);
                } else {
                    print_profile_detail(&created);
                }
                Ok(())
            }
            ProfileCommand::Show { name, json, qr } => {
                let target = name.as_deref().or(profile_name.as_deref());
                let summary = show_profile(&base_data_dir, target)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    print_profile_detail(&summary);
                    if qr {
                        let target_dir = resolve_profile_dir(&base_data_dir, target)?;
                        let target_sock = target_dir.join("aethermeshd.sock");
                        let invite_uri = if target_sock.exists() {
                            send_ipc_request(&target_sock, &IpcRequest::Invite)
                                .await
                                .ok()
                                .and_then(|v| v["uri"].as_str().map(str::to_string))
                        } else {
                            None
                        }
                        .or_else(|| {
                            summary.node_id.as_deref().map(|id| {
                                let alias = summary.alias.as_deref().unwrap_or(&summary.name);
                                format!("aether://{id}?alias={alias}")
                            })
                        });
                        if let Some(uri) = invite_uri {
                            println!();
                            println!("{}", render_terminal_qr(&uri)?);
                            println!("invite:    {uri}");
                        } else {
                            bail!("profile has no initialized node_id yet; start its daemon first");
                        }
                    }
                }
                Ok(())
            }
            ProfileCommand::SetAvatar { path, json } => {
                let av = set_profile_avatar_from_file(&data_dir, &path)?;
                let notified = if socket_path.exists() {
                    send_ipc_request(&socket_path, &IpcRequest::ReloadAvatar)
                        .await
                        .is_ok()
                } else {
                    false
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "profile": profile_name.as_deref().unwrap_or("default"),
                            "data_dir": data_dir.display().to_string(),
                            "has_avatar": true,
                            "avatar_hash": av.avatar_hash,
                            "mime_type": av.mime_type,
                            "bytes": av.data.len(),
                            "daemon_notified": notified,
                        }))?
                    );
                } else {
                    println!(
                        "avatar set ({}, {} bytes, sha256={}..){}",
                        av.mime_type,
                        av.data.len(),
                        &av.avatar_hash[..16],
                        if notified {
                            " [live daemon updated]"
                        } else {
                            ""
                        }
                    );
                }
                Ok(())
            }
            ProfileCommand::ClearAvatar { json } => {
                clear_profile_avatar(&data_dir)?;
                let notified = if socket_path.exists() {
                    send_ipc_request(&socket_path, &IpcRequest::ReloadAvatar)
                        .await
                        .is_ok()
                } else {
                    false
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "profile": profile_name.as_deref().unwrap_or("default"),
                            "data_dir": data_dir.display().to_string(),
                            "has_avatar": false,
                            "daemon_notified": notified,
                        }))?
                    );
                } else {
                    println!(
                        "avatar cleared{}",
                        if notified {
                            " [live daemon updated]"
                        } else {
                            ""
                        }
                    );
                }
                Ok(())
            }
            ProfileCommand::Delete { name, yes } => {
                if !yes {
                    bail!(
                        "refusing to delete profile '{name}' without --yes (deletes keys and local database)"
                    );
                }
                delete_profile(&base_data_dir, &name)?;
                println!("deleted profile '{name}'");
                Ok(())
            }
        },

        Command::Stop => {
            let _ = send_ipc_request(&socket_path, &IpcRequest::Stop).await?;
            println!("daemon stopping");
            Ok(())
        }

        Command::Stdio {
            alias,
            avatar,
            port,
            channel,
            to,
            tor,
            i2p,
            ble,
            no_lan_discovery,
            peers,
        } => {
            let node = CliNode::start(NodeConfig {
                data_dir,
                profile: profile_name,
                alias,
                avatar_path: avatar,
                quic_port: port,
                enable_tor: tor,
                enable_i2p: i2p,
                enable_ble: ble,
                enable_lan_discovery: !no_lan_discovery,
                initial_peers: peers,
            })
            .await?;

            // Emit initial ready banner as NDJSON on stdout
            let st = node.status().await;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "type": "ready",
                    "status": st,
                }))?
            );

            let mut ev_rx = node.subscribe();
            let ev_task = tokio::spawn(async move {
                while let Ok(ev) = ev_rx.recv().await {
                    if let Ok(line) = serde_json::to_string(&ev) {
                        println!("{line}");
                    }
                }
            });

            let stdin = BufReader::new(tokio::io::stdin());
            let mut lines = stdin.lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with('{') {
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                        if let Some(target) = val.get("connect").and_then(Value::as_str) {
                            let res = node.connect_peer(target).await;
                            println!(
                                "{}",
                                serde_json::to_string(&serde_json::json!({
                                    "type": "connect_result",
                                    "ok": res.is_ok(),
                                    "detail": res.as_ref().ok(),
                                    "error": res.as_ref().err().map(|e| e.to_string()),
                                }))?
                            );
                            continue;
                        }
                        if let Some(text) = val.get("text").and_then(Value::as_str) {
                            let msg_to = val.get("to").and_then(Value::as_str).or(to.as_deref());
                            let msg_ch = val
                                .get("channel")
                                .and_then(Value::as_str)
                                .unwrap_or(&channel);
                            let res = node.send_message(msg_to, msg_ch, text).await;
                            println!(
                                "{}",
                                serde_json::to_string(&serde_json::json!({
                                    "type": "send_result",
                                    "ok": res.is_ok(),
                                    "result": res.as_ref().ok(),
                                    "error": res.as_ref().err().map(|e| e.to_string()),
                                }))?
                            );
                            continue;
                        }
                    }
                }
                let res = node.send_message(to.as_deref(), &channel, trimmed).await;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "type": "send_result",
                        "ok": res.is_ok(),
                        "result": res.as_ref().ok(),
                        "error": res.as_ref().err().map(|e| e.to_string()),
                    }))?
                );
            }

            node.shutdown();
            ev_task.abort();
            Ok(())
        }
    }
}

fn print_profile_row(p: &ProfileSummary) {
    let id_short = p
        .node_id
        .as_deref()
        .map(|s| &s[..s.len().min(12)])
        .unwrap_or("-");
    let av = p
        .avatar_hash
        .as_deref()
        .map(|h| &h[..h.len().min(8)])
        .unwrap_or("-");
    let port = p
        .quic_port
        .map(|v| v.to_string())
        .unwrap_or_else(|| "auto".into());
    println!(
        "{:<16}  id={}  alias={}  port={}  avatar={}",
        p.name,
        id_short,
        p.alias.as_deref().unwrap_or("-"),
        port,
        av
    );
}

fn print_profile_detail(p: &ProfileSummary) {
    println!("profile:   {}", p.name);
    println!("default:   {}", p.is_default);
    println!("data_dir:  {}", p.data_dir);
    println!("node_id:   {}", p.node_id.as_deref().unwrap_or("-"));
    println!("alias:     {}", p.alias.as_deref().unwrap_or("-"));
    println!(
        "quic_port: {}",
        p.quic_port
            .map(|v| v.to_string())
            .unwrap_or_else(|| "auto".into())
    );
    println!(
        "avatar:    {}",
        p.avatar_hash
            .as_deref()
            .map(|h| format!("{} ({})", h, p.avatar_mime.as_deref().unwrap_or("image")))
            .unwrap_or_else(|| "-".into())
    );
}

fn render_terminal_qr(data: &str) -> Result<String> {
    let trimmed = data.trim();
    if trimmed.is_empty() {
        bail!("cannot render QR code for empty URI");
    }
    let code = qrcode::QrCode::new(trimmed.as_bytes())?;
    let rendered = code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}

fn read_message_text(parts: &[String], force_stdin: bool) -> Result<String> {
    let want_stdin = force_stdin
        || (parts.len() == 1 && parts[0] == "-")
        || (parts.is_empty() && !io::stdin().is_terminal());
    let text = if want_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        buf.trim_end_matches(&['\r', '\n'][..]).to_string()
    } else {
        parts.join(" ")
    };
    if text.trim().is_empty() {
        bail!("message is empty (pass text as argument or pipe via stdin)");
    }
    Ok(text)
}

fn event_matches(
    ev: &CliEvent,
    channel_filter: Option<&str>,
    from_filter: Option<&str>,
    include_events: bool,
) -> bool {
    match ev {
        CliEvent::Message {
            from_id,
            from_alias,
            channel,
            ..
        } => {
            if let Some(ch) = channel_filter {
                if channel != ch {
                    return false;
                }
            }
            if let Some(from) = from_filter {
                let q = from.to_ascii_lowercase();
                if !from_alias.eq_ignore_ascii_case(&q)
                    && !from_id.to_ascii_lowercase().starts_with(&q)
                {
                    return false;
                }
            }
            true
        }
        _ => include_events,
    }
}

fn print_event(ev: &CliEvent, as_json: bool) -> Result<()> {
    if as_json {
        println!("{}", serde_json::to_string(ev)?);
    } else {
        match ev {
            CliEvent::Message {
                from_alias,
                channel,
                text,
                link_tier,
                ..
            } => {
                println!("[#{channel}][tier={link_tier}] {from_alias}: {text}");
            }
            other => {
                println!("{}", serde_json::to_string(other)?);
            }
        }
    }
    io::stdout().flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_filter_matches_channel_and_sender() {
        let msg = CliEvent::Message {
            from_id: "abcdef1234567890".into(),
            from_alias: "q6a-bot".into(),
            channel: "alerts".into(),
            text: "CPU 72C".into(),
            link_tier: 2,
            timestamp_ms: 1,
        };
        assert!(event_matches(&msg, Some("alerts"), Some("q6a-bot"), false));
        assert!(event_matches(&msg, Some("alerts"), Some("abcdef"), false));
        assert!(!event_matches(&msg, Some("nearby"), None, false));
        assert!(!event_matches(&msg, None, Some("other"), false));
    }

    #[tokio::test]
    async fn two_cli_nodes_exchange_broadcast_and_encrypted_direct_messages() {
        let base =
            std::env::temp_dir().join(format!("aethermesh-cli-test-{}", rand::random::<u64>()));
        let dir_a = base.join("node-a");
        let dir_b = base.join("node-b");

        let node_b = CliNode::start(NodeConfig {
            data_dir: dir_b.clone(),
            profile: None,
            alias: Some("foad-phone".into()),
            avatar_path: None,
            quic_port: Some(0),
            enable_tor: false,
            enable_i2p: false,
            enable_ble: false,
            enable_lan_discovery: false,
            initial_peers: vec![],
        })
        .await
        .unwrap();
        let port_b = node_b.status().await.quic_port;

        let node_a = CliNode::start(NodeConfig {
            data_dir: dir_a.clone(),
            profile: None,
            alias: Some("q6a-bot".into()),
            avatar_path: None,
            quic_port: Some(0),
            enable_tor: false,
            enable_i2p: false,
            enable_ble: false,
            enable_lan_discovery: false,
            initial_peers: vec![format!("127.0.0.1:{port_b}")],
        })
        .await
        .unwrap();

        let mut rx_b = node_b.subscribe();
        let mut rx_a = node_a.subscribe();

        // Wait until both nodes see each other over the single bidirectional QUIC link.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !node_a.peers().await.is_empty() && !node_b.peers().await.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "nodes did not discover each other over manual QUIC link"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 1. Broadcast from q6a-bot -> foad-phone
        node_a
            .send_message(None, "nearby", "Q6A health: OK temp=54C")
            .await
            .unwrap();
        let got_bcast = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(CliEvent::Message {
                    from_alias,
                    channel,
                    text,
                    ..
                }) = rx_b.recv().await
                {
                    if text == "Q6A health: OK temp=54C" {
                        return (from_alias, channel, text);
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got_bcast.0, "q6a-bot");
        assert_eq!(got_bcast.1, "nearby");

        let node_b_id = node_b.status().await.node_id;
        // 2. Direct Noise-XX E2E encrypted reply from foad-phone -> q6a-bot
        node_b
            .send_message(Some("q6a-bot"), "nearby", "Ack, check NVMe SMART")
            .await
            .unwrap();
        let got_dm = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(CliEvent::Message {
                    from_alias,
                    channel,
                    text,
                    ..
                }) = rx_a.recv().await
                {
                    if text == "Ack, check NVMe SMART" {
                        return (from_alias, channel, text);
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got_dm.0, "foad-phone");
        assert_eq!(
            got_dm.1, node_b_id,
            "incoming DM channel must equal sender node_id"
        );

        node_a.shutdown();
        node_b.shutdown();
        let _ = std::fs::remove_dir_all(&base);
    }

    fn make_test_png(r: u8, g: u8, b: u8) -> Vec<u8> {
        // Minimal valid 2x2 RGB PNG constructed cleanly without extra dev-deps.
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        fn write_chunk(dst: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
            dst.extend_from_slice(kind);
            dst.extend_from_slice(data);
            let mut crc: u32 = 0xFFFF_FFFF;
            for &byte in kind.iter().chain(data.iter()) {
                crc ^= byte as u32;
                for _ in 0..8 {
                    crc = if (crc & 1) != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            dst.extend_from_slice(&(!crc).to_be_bytes());
        }
        // IHDR: 1x1, 8-bit RGB
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        write_chunk(&mut buf, b"IHDR", &ihdr);
        // Raw uncompressed zlib block for 1 scanline: filter=0 + (r, g, b)
        let raw_scan = [0u8, r, g, b];
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for &byte in &raw_scan {
            s1 = (s1 + byte as u32) % 65521;
            s2 = (s2 + s1) % 65521;
        }
        let adler = (s2 << 16) | s1;
        let mut zlib = vec![0x78, 0x01, 0x01, 0x04, 0x00, 0xFB, 0xFF];
        zlib.extend_from_slice(&raw_scan);
        zlib.extend_from_slice(&adler.to_be_bytes());
        write_chunk(&mut buf, b"IDAT", &zlib);
        write_chunk(&mut buf, b"IEND", &[]);
        buf
    }

    #[tokio::test]
    async fn two_simultaneous_local_profiles_discover_dm_and_sync_avatars() {
        let base = std::env::temp_dir().join(format!(
            "aethermesh-multiprofile-e2e-{}",
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let png_alpha = make_test_png(0x2D, 0xD4, 0xBF);
        let png_beta = make_test_png(0x38, 0xBD, 0xF8);
        let img_alpha = base.join("alpha.png");
        let img_beta = base.join("beta.png");
        std::fs::write(&img_alpha, &png_alpha).unwrap();
        std::fs::write(&img_beta, &png_beta).unwrap();

        let prof_a =
            create_profile(&base, "alpha", Some("AlphaBot"), Some(&img_alpha), Some(0)).unwrap();
        let prof_b =
            create_profile(&base, "beta", Some("BetaBot"), Some(&img_beta), Some(0)).unwrap();
        assert_ne!(prof_a.node_id, prof_b.node_id);
        assert!(prof_a.has_avatar);
        assert!(prof_b.has_avatar);

        let dir_a = resolve_profile_dir(&base, Some("alpha")).unwrap();
        let dir_b = resolve_profile_dir(&base, Some("beta")).unwrap();

        let node_a = CliNode::start(NodeConfig {
            data_dir: dir_a.clone(),
            profile: Some("alpha".into()),
            alias: None,
            avatar_path: None,
            quic_port: None,
            enable_tor: false,
            enable_i2p: false,
            enable_ble: false,
            enable_lan_discovery: true,
            initial_peers: vec![],
        })
        .await
        .unwrap();

        let node_b = CliNode::start(NodeConfig {
            data_dir: dir_b.clone(),
            profile: Some("beta".into()),
            alias: None,
            avatar_path: None,
            quic_port: None,
            enable_tor: false,
            enable_i2p: false,
            enable_ble: false,
            enable_lan_discovery: true,
            initial_peers: vec![],
        })
        .await
        .unwrap();

        let st_a = node_a.status().await;
        let st_b = node_b.status().await;
        assert_ne!(st_a.quic_port, st_b.quic_port);
        assert_eq!(st_a.profile.as_deref(), Some("alpha"));
        assert_eq!(st_b.profile.as_deref(), Some("beta"));
        assert!(st_a.has_avatar);
        assert!(st_b.has_avatar);
        assert_eq!(node_a.get_own_avatar().await.unwrap().data, png_alpha);
        assert_eq!(node_b.get_own_avatar().await.unwrap().data, png_beta);

        let mut rx_a = node_a.subscribe();
        let mut rx_b = node_b.subscribe();

        // Wait for automatic same-host LAN discovery + Noise-XX + mutual avatar sync.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let a_sees_b = node_a
                .peers()
                .await
                .iter()
                .any(|p| p.id == st_b.node_id && p.has_avatar);
            let b_sees_a = node_b
                .peers()
                .await
                .iter()
                .any(|p| p.id == st_a.node_id && p.has_avatar);
            let a_has_b_bytes = node_a
                .get_peer_avatar(&st_b.node_id)
                .await
                .ok()
                .flatten()
                .is_some();
            let b_has_a_bytes = node_b
                .get_peer_avatar(&st_a.node_id)
                .await
                .ok()
                .flatten()
                .is_some();
            if a_sees_b && b_sees_a && a_has_b_bytes && b_has_a_bytes {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "profiles failed to discover each other and sync avatars (a_sees_b={a_sees_b}, b_sees_a={b_sees_a}, a_has_b={a_has_b_bytes}, b_has_a={b_has_a_bytes})"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Verify synced avatar bytes match each peer's original PNG bytes and SHA-256 hash.
        let synced_b_on_a = node_a
            .get_peer_avatar(&st_b.node_id)
            .await
            .unwrap()
            .unwrap();
        let synced_a_on_b = node_b
            .get_peer_avatar(&st_a.node_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(synced_b_on_a.data, png_beta);
        assert_eq!(synced_b_on_a.mime_type, "image/png");
        assert_eq!(Some(synced_b_on_a.avatar_hash), prof_b.avatar_hash);
        assert_eq!(synced_a_on_b.data, png_alpha);
        assert_eq!(synced_a_on_b.mime_type, "image/png");
        assert_eq!(Some(synced_a_on_b.avatar_hash), prof_a.avatar_hash);

        // Exchange Noise-XX encrypted DMs in both directions.
        node_a
            .send_message(Some("BetaBot"), "nearby", "hello from alpha")
            .await
            .unwrap();
        let dm_at_b = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(CliEvent::Message {
                    from_alias,
                    channel,
                    text,
                    ..
                }) = rx_b.recv().await
                {
                    if text == "hello from alpha" {
                        return (from_alias, channel, text);
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(dm_at_b.0, "AlphaBot");
        assert_eq!(dm_at_b.1, st_a.node_id);

        node_b
            .send_message(Some("AlphaBot"), "nearby", "reply from beta")
            .await
            .unwrap();
        let dm_at_a = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(CliEvent::Message {
                    from_alias,
                    channel,
                    text,
                    ..
                }) = rx_a.recv().await
                {
                    if text == "reply from beta" {
                        return (from_alias, channel, text);
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(dm_at_a.0, "BetaBot");
        assert_eq!(dm_at_a.1, st_b.node_id);

        node_a.shutdown();
        node_b.shutdown();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn render_terminal_qr_produces_unicode_halfblock_matrix() {
        let uri = "aether://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef?alias=alpha&onion=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
        let qr = render_terminal_qr(uri).unwrap();
        assert!(qr.lines().count() >= 15);
        assert!(qr.contains('█') || qr.contains('▀') || qr.contains('▄'));
        assert!(render_terminal_qr("").is_err());
    }
}
