//! Authenticated WebSocket event stream.

use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{
    CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade, close_code,
};
use axum::response::Response;
use modern_rtx_protocol::{ClientFrame, ErrorCode, PROTOCOL_VERSION, ServerFrame};
use tokio::time::timeout;

use crate::state::Shared;

/// `GET /v1/events` — upgrade to the authenticated event stream.
///
/// The first client frame must be `{"type":"authenticate", ...}`; the server
/// then sends `ready` and subsequent `message`/`error` frames. See
/// `protocol/native-protocol.md` for the full semantics.
#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "events",
    responses((status = 101, description = "WebSocket upgrade to the authenticated event stream"))
)]
pub async fn events(ws: WebSocketUpgrade, State(state): State<Shared>) -> Response {
    let max_bytes = state.config.max_frame_bytes;
    ws.max_frame_size(max_bytes)
        .max_message_size(max_bytes)
        .on_upgrade(move |socket| handle(socket, state))
}

async fn handle(mut socket: WebSocket, state: Shared) {
    let auth_timeout = state.config.auth_timeout;
    let first = match timeout(auth_timeout, socket.recv()).await {
        Err(_) => {
            let _ = error_close(
                &mut socket,
                ErrorCode::Unauthorized,
                "authentication timed out",
            )
            .await;
            return;
        }
        Ok(None) | Ok(Some(Err(_))) => return,
        Ok(Some(Ok(frame))) => frame,
    };

    let text = match first {
        WsMessage::Text(text) => text,
        _ => {
            let _ = error_close(
                &mut socket,
                ErrorCode::InvalidRequest,
                "expected an authenticate frame",
            )
            .await;
            return;
        }
    };

    let client_frame: ClientFrame = match serde_json::from_str(&text) {
        Ok(frame) => frame,
        Err(_) => {
            let _ = error_close(
                &mut socket,
                ErrorCode::InvalidRequest,
                "malformed authenticate frame",
            )
            .await;
            return;
        }
    };

    let ClientFrame::Authenticate {
        token,
        protocol_version,
    } = client_frame;
    if protocol_version != PROTOCOL_VERSION {
        let _ = error_close(
            &mut socket,
            ErrorCode::UnsupportedProtocol,
            "unsupported protocol version",
        )
        .await;
        return;
    }

    // Subscribe **before** authenticating. A token revoked between the
    // authentication and a later subscription would otherwise miss the event
    // that revokes it, and the socket would keep running on a dead session.
    // Events broadcast while the authentication awaits stay queued here.
    let mut events = state.events.subscribe();

    let session = match state.authenticate(&token).await {
        Ok(session) => session,
        Err(_) => {
            let _ = error_close(
                &mut socket,
                ErrorCode::Unauthorized,
                "invalid or expired token",
            )
            .await;
            return;
        }
    };
    let user = match state.user(&session.user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            let _ = error_close(&mut socket, ErrorCode::Unauthorized, "unknown session user").await;
            return;
        }
        Err(_) => {
            let _ = error_close(&mut socket, ErrorCode::Internal, "session lookup failed").await;
            return;
        }
    };
    let user_id = session.user_id.clone();

    let ready = ServerFrame::Ready {
        user,
        protocol_version: PROTOCOL_VERSION,
    };
    if send_frame(&mut socket, &ready).await.is_err() {
        return;
    }

    let expires_at = session.expires_at;
    loop {
        let remaining = expires_at - time::OffsetDateTime::now_utc();
        if remaining <= time::Duration::ZERO {
            let _ = error_close(&mut socket, ErrorCode::Unauthorized, "session expired").await;
            return;
        }
        let sleep_for = Duration::try_from(remaining).unwrap_or(Duration::from_secs(1));

        tokio::select! {
            () = tokio::time::sleep(sleep_for) => {
                let _ = error_close(&mut socket, ErrorCode::Unauthorized, "session expired").await;
                return;
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) | Some(Ok(WsMessage::Close(_))) => return,
                    Some(Ok(WsMessage::Ping(_))) | Some(Ok(WsMessage::Pong(_))) => {}
                    Some(Ok(WsMessage::Text(_))) | Some(Ok(WsMessage::Binary(_))) => {
                        let _ = error_close(
                            &mut socket,
                            ErrorCode::InvalidRequest,
                            "no further client frames are accepted after authentication",
                        )
                        .await;
                        return;
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Ok(event) => {
                        let frame = match event {
                            crate::state::ServerEvent::Message(message) => {
                                ServerFrame::Message { message: *message }
                            }
                            crate::state::ServerEvent::ContactsChanged => {
                                ServerFrame::ContactsChanged
                            }
                            crate::state::ServerEvent::DirectoryChanged(account) => {
                                if account != user_id {
                                    continue;
                                }
                                ServerFrame::DirectoryChanged
                            }
                            crate::state::ServerEvent::AccessRevoked(account) => {
                                if account != user_id {
                                    continue;
                                }
                                // The announcement names the account, not this
                                // socket's session: a stale logout revokes the
                                // older sessions only, so revalidate the token
                                // this socket authenticated with and close it
                                // only when that token is really gone.
                                match state.token_is_live(&token, &user_id).await {
                                    Ok(true) => continue,
                                    Ok(false) => {
                                        // Tell the revoked client before closing,
                                        // so it clears its local session instead
                                        // of assuming it is still signed in.
                                        let _ = send_frame(
                                            &mut socket,
                                            &ServerFrame::AccessRevoked,
                                        )
                                        .await;
                                        let _ = socket
                                            .send(WsMessage::Close(Some(CloseFrame {
                                                code: close_code::POLICY,
                                                reason: "the account was signed out".into(),
                                            })))
                                            .await;
                                        return;
                                    }
                                    Err(error) => {
                                        // Authorization is indeterminate: the
                                        // store could not confirm whether this
                                        // socket's token is still live. Fail
                                        // closed instead of continuing to
                                        // deliver account events under an
                                        // unknown authorization; a reconnect
                                        // revalidates the token and either
                                        // resumes or gets a 401. Do not claim
                                        // the account was signed out, because
                                        // this may only be a transient error.
                                        tracing::warn!(
                                            %error,
                                            "could not revalidate a socket after a revocation announcement; closing it"
                                        );
                                        let _ = error_close(
                                            &mut socket,
                                            ErrorCode::Internal,
                                            "authorization could not be confirmed; reconnect",
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            }
                        };
                        if !frame.visible_to(&user_id) {
                            continue;
                        }
                        if send_frame(&mut socket, &frame).await.is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let _ = error_close(
                            &mut socket,
                            ErrorCode::CapacityExceeded,
                            "client lagged; reconnect and refetch history",
                        )
                        .await;
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        }
    }
}

async fn send_frame(socket: &mut WebSocket, frame: &ServerFrame) -> Result<(), axum::Error> {
    let text = serde_json::to_string(frame).unwrap_or_else(|_| {
        "{\"type\":\"error\",\"code\":\"internal\",\"message\":\"serialization failed\"}"
            .to_string()
    });
    socket.send(WsMessage::Text(text.into())).await
}

async fn error_close(
    socket: &mut WebSocket,
    code: ErrorCode,
    message: &str,
) -> Result<(), axum::Error> {
    let frame = ServerFrame::Error {
        code,
        message: message.to_string(),
    };
    let _ = send_frame(socket, &frame).await;
    socket
        .send(WsMessage::Close(Some(CloseFrame {
            code: close_code::POLICY,
            reason: message.to_string().into(),
        })))
        .await
}
