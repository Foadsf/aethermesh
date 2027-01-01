use crate::node::{CliEvent, CliNode};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Peers,
    Invite,
    Connect {
        target: String,
    },
    Send {
        to: Option<String>,
        channel: String,
        text: String,
    },
    Listen {
        include_events: bool,
    },
    ReloadAvatar,
    GetAvatar {
        peer: Option<String>,
    },
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl IpcResponse {
    fn ok_val<T: Serialize>(v: &T) -> Self {
        Self {
            ok: true,
            data: serde_json::to_value(v).ok(),
            error: None,
        }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[cfg(unix)]
pub async fn serve_unix_ipc(
    socket_path: &Path,
    node: Arc<CliNode>,
    stop_tx: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        if UnixStream::connect(socket_path).await.is_ok() {
            bail!(
                "another aethermesh-cli daemon is already listening on {}",
                socket_path.display()
            );
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    info!(socket = %socket_path.display(), "Daemon IPC socket listening");

    let stop_slot = Arc::new(tokio::sync::Mutex::new(Some(stop_tx)));

    loop {
        let (stream, _) = listener.accept().await?;
        let node = node.clone();
        let stop_slot = stop_slot.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, node, stop_slot).await {
                debug!(error = %err, "IPC client session ended");
            }
        });
    }
}

#[cfg(unix)]
async fn handle_client(
    stream: tokio::net::UnixStream,
    node: Arc<CliNode>,
    stop_slot: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let Some(line) = lines.next_line().await? else {
        return Ok(());
    };
    let req: IpcRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(err) => {
            write_json_line(
                &mut writer,
                &IpcResponse::err(format!("invalid JSON: {err}")),
            )
            .await?;
            return Ok(());
        }
    };

    debug!(request = ?req, "Handling IPC request");

    match req {
        IpcRequest::Status => {
            let st = node.status().await;
            write_json_line(&mut writer, &IpcResponse::ok_val(&st)).await?;
        }
        IpcRequest::Peers => {
            let peers = node.peers().await;
            write_json_line(&mut writer, &IpcResponse::ok_val(&peers)).await?;
        }
        IpcRequest::Invite => {
            let uri = node.invite_uri().await;
            write_json_line(
                &mut writer,
                &IpcResponse::ok_val(&serde_json::json!({ "uri": uri })),
            )
            .await?;
        }
        IpcRequest::Connect { target } => {
            let resp = match node.connect_peer(&target).await {
                Ok(detail) => IpcResponse::ok_val(&serde_json::json!({ "detail": detail })),
                Err(err) => IpcResponse::err(err.to_string()),
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::Send { to, channel, text } => {
            let resp = match node.send_message(to.as_deref(), &channel, &text).await {
                Ok(res) => IpcResponse::ok_val(&res),
                Err(err) => IpcResponse::err(err.to_string()),
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::ReloadAvatar => {
            let resp = match node.reload_avatar().await {
                Ok(hash) => IpcResponse::ok_val(&serde_json::json!({
                    "has_avatar": hash.is_some(),
                    "avatar_hash": hash,
                })),
                Err(err) => IpcResponse::err(err.to_string()),
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::GetAvatar { peer } => {
            let res = match peer.as_deref() {
                Some(q) => node.get_peer_avatar(q).await,
                None => Ok(node.get_own_avatar().await),
            };
            let resp = match res {
                Ok(Some(av)) => IpcResponse::ok_val(&serde_json::json!({
                    "has_avatar": true,
                    "avatar_hash": av.avatar_hash,
                    "mime_type": av.mime_type,
                    "bytes": av.data.len(),
                })),
                Ok(None) => IpcResponse::ok_val(&serde_json::json!({
                    "has_avatar": false,
                })),
                Err(err) => IpcResponse::err(err.to_string()),
            };
            write_json_line(&mut writer, &resp).await?;
        }
        IpcRequest::Stop => {
            write_json_line(
                &mut writer,
                &IpcResponse::ok_val(&serde_json::json!({ "stopping": true })),
            )
            .await?;
            if let Some(tx) = stop_slot.lock().await.take() {
                let _ = tx.send(());
            }
        }
        IpcRequest::Listen { include_events } => {
            let mut rx = node.subscribe();
            write_json_line(
                &mut writer,
                &IpcResponse::ok_val(&serde_json::json!({ "subscribed": true })),
            )
            .await?;
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if !include_events && !matches!(ev, CliEvent::Message { .. }) {
                            continue;
                        }
                        if write_json_line(&mut writer, &ev).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(skipped = n, "IPC listener lagged behind broadcast channel");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<Value> {
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path).await.map_err(|err| {
        anyhow!(
            "cannot connect to AetherMesh daemon at {} ({err}). Start it with `aethermesh-cli daemon`.",
            socket_path.display()
        )
    })?;
    let (reader, mut writer) = stream.into_split();
    write_json_line(&mut writer, req).await?;

    let mut lines = BufReader::new(reader).lines();
    let Some(line) = lines.next_line().await? else {
        bail!("daemon closed IPC connection without a response");
    };
    let resp: IpcResponse = serde_json::from_str(&line)?;
    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        bail!(resp.error.unwrap_or_else(|| "unknown daemon error".into()))
    }
}

#[cfg(unix)]
pub async fn stream_ipc_events(
    socket_path: &Path,
    include_events: bool,
) -> Result<tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>> {
    use tokio::net::UnixStream;

    let stream = UnixStream::connect(socket_path).await.map_err(|err| {
        anyhow!(
            "cannot connect to AetherMesh daemon at {} ({err}). Start it with `aethermesh-cli daemon`.",
            socket_path.display()
        )
    })?;
    let (reader, mut writer) = stream.into_split();
    write_json_line(&mut writer, &IpcRequest::Listen { include_events }).await?;

    let mut lines = BufReader::new(reader).lines();
    let Some(ack_line) = lines.next_line().await? else {
        bail!("daemon closed IPC stream before subscription ack");
    };
    let ack: IpcResponse = serde_json::from_str(&ack_line)?;
    if !ack.ok {
        bail!(ack.error.unwrap_or_else(|| "failed to subscribe".into()));
    }
    Ok(lines)
}

#[cfg(not(unix))]
pub async fn serve_unix_ipc(
    _socket_path: &Path,
    _node: Arc<CliNode>,
    _stop_tx: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    bail!("daemon UNIX socket IPC is only supported on Unix/Linux targets; use `aethermesh-cli stdio`")
}

#[cfg(not(unix))]
pub async fn send_ipc_request(_socket_path: &Path, _req: &IpcRequest) -> Result<Value> {
    bail!("daemon UNIX socket IPC is only supported on Unix/Linux targets; use `aethermesh-cli stdio`")
}

async fn write_json_line<W: tokio::io::AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    val: &T,
) -> Result<()> {
    let mut line = serde_json::to_string(val)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
