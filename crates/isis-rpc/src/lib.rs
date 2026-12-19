//! Unix-socket NDJSON control protocol for `isisd` and `isisctl`.

use std::future::Future;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Errors produced by RPC client or server operations.
#[derive(Debug, Error)]
pub enum RpcError {
    /// Unix socket I/O error.
    #[error("RPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization error.
    #[error("RPC JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Daemon returned an error response.
    #[error("daemon error: {0}")]
    Remote(String),
}

/// Control request sent from `isisctl` to `isisd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum RpcRequest {
    /// Health check.
    Health,
    /// Full daemon snapshot.
    Snapshot,
    /// Active IS-IS adjacencies.
    Adjacencies,
    /// LSDB summaries.
    Lsdb,
    /// Installed IP routes.
    Routes,
    /// Installed SR-MPLS LFIB label entries.
    Labels,
    /// Trigger live configuration reload.
    Reload,
}

/// Control response returned by `isisd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResponse {
    /// Successful response.
    Ok {
        /// JSON payload.
        data: serde_json::Value,
    },
    /// Error response.
    Error {
        /// Human-readable message.
        message: String,
    },
}

/// Send one [`RpcRequest`] to a running `isisd` Unix socket.
///
/// # Errors
///
/// Returns [`RpcError`] on socket, JSON, or daemon error.
pub async fn send_request(
    socket_path: &Path,
    request: &RpcRequest,
) -> Result<serde_json::Value, RpcError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut line = serde_json::to_string(request)?;
    line.push('\n');
    write_half.write_all(line.as_bytes()).await?;
    write_half.shutdown().await?;

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: RpcResponse = serde_json::from_str(resp_line.trim())?;
    match resp {
        RpcResponse::Ok { data } => Ok(data),
        RpcResponse::Error { message } => Err(RpcError::Remote(message)),
    }
}

/// Serve one incoming Unix-socket RPC connection.
///
/// # Errors
///
/// Returns [`RpcError`] on I/O failure.
pub async fn serve_connection<F, Fut>(stream: UnixStream, handler: F) -> Result<(), RpcError>
where
    F: FnOnce(RpcRequest) -> Fut,
    Fut: Future<Output = RpcResponse>,
{
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    if reader.read_line(&mut line).await? == 0 {
        return Ok(());
    }
    let response = match serde_json::from_str::<RpcRequest>(line.trim()) {
        Ok(req) => handler(req).await,
        Err(err) => RpcResponse::Error {
            message: format!("invalid request: {err}"),
        },
    };
    let mut out = serde_json::to_string(&response)?;
    out.push('\n');
    write_half.write_all(out.as_bytes()).await?;
    write_half.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::net::UnixListener;

    use super::*;

    #[tokio::test]
    async fn rpc_roundtrip_over_unix_socket() {
        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        let Ok(dir) = dir else { return };
        let sock = dir.path().join("isisd.sock");
        let listener = UnixListener::bind(&sock);
        assert!(listener.is_ok());
        let Ok(listener) = listener else { return };

        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = serve_connection(stream, |req| async move {
                    match req {
                        RpcRequest::Health => RpcResponse::Ok {
                            data: serde_json::json!({ "ok": true }),
                        },
                        _ => RpcResponse::Error {
                            message: "unsupported".to_string(),
                        },
                    }
                })
                .await;
            }
        });

        let res = send_request(&sock, &RpcRequest::Health).await;
        assert!(res.is_ok());
        if let Ok(v) = res {
            assert_eq!(v["ok"], serde_json::json!(true));
        }
        let _ = server.await;
    }
}
