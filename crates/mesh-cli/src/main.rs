mod ipc;
mod node;

use anyhow::{bail, Result};
use clap::{ArgAction, Parser, Subcommand};
use ipc::{send_ipc_request, serve_unix_ipc, IpcRequest};
use mesh_core::wire::QUIC_PORT;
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
    /// Persistent data directory (identity.bin, alias.txt, peers.json, socket)
    #[arg(long, global = true, env = "AETHERMESH_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Daemon UNIX socket path (default: <data-dir>/aethermeshd.sock)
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
        /// Human-readable node alias (persisted in <data-dir>/alias.txt)
        #[arg(long)]
        alias: Option<String>,

        /// QUIC UDP port (default 41777; 0 = ephemeral)
        #[arg(long, default_value_t = QUIC_PORT)]
        port: u16,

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
    Invite,

    /// Connect the running daemon to a LAN IP[:port] or overlay peer URI
    Connect {
        /// Target ip[:port], aether://..., *.onion, or *.b32.i2p
        target: String,
    },

    /// Gracefully stop the running daemon
    Stop,

    /// Run a standalone embedded node reading lines from stdin and printing NDJSON events on stdout
    Stdio {
        #[arg(long)]
        alias: Option<String>,

        #[arg(long, default_value_t = QUIC_PORT)]
        port: u16,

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

    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let socket_path = cli
        .socket
        .unwrap_or_else(|| data_dir.join("aethermeshd.sock"));

    match cli.command {
        Command::Daemon {
            alias,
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
                alias,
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
                        println!(
                            "{}  {}  tier={}  noise={}  onion={}",
                            &p.id[..12],
                            p.alias,
                            p.link_tier,
                            if p.noise_ready { "ready" } else { "pending" },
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
                println!("alias:     {}", st.alias);
                println!("quic_port: {}", st.quic_port);
                println!("lan_addrs: {}", st.lan_addrs.join(", "));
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

        Command::Invite => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Invite).await?;
            println!("{}", data["uri"].as_str().unwrap_or_default());
            Ok(())
        }

        Command::Connect { target } => {
            let data = send_ipc_request(&socket_path, &IpcRequest::Connect { target }).await?;
            println!("{}", data["detail"].as_str().unwrap_or("connected"));
            Ok(())
        }

        Command::Stop => {
            let _ = send_ipc_request(&socket_path, &IpcRequest::Stop).await?;
            println!("daemon stopping");
            Ok(())
        }

        Command::Stdio {
            alias,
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
                alias,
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
            alias: Some("foad-phone".into()),
            quic_port: 0,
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
            alias: Some("q6a-bot".into()),
            quic_port: 0,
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
}
