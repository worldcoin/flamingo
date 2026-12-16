//! Native WebSocket upgrade, TLS and message I/O.

use std::sync::Arc;
use std::time::Duration;

use flamingo_verifier_api_types::{ErrorEnvelope, MAX_MATCH_BODY_BYTES};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{ClientRequestBuilder, Message};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};

use super::{Frame, websocket_url};
use crate::client::classify_envelope;
use crate::{Config, Error};

pub(super) type Upgrade = ClientRequestBuilder;
pub(super) type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Creates the WebSocket upgrade request.
pub fn build_request(config: &Config) -> Result<ClientRequestBuilder, Error> {
    let url = websocket_url(config.host_url())?;
    let uri = url
        .as_str()
        .parse::<tokio_tungstenite::tungstenite::http::Uri>()
        .map_err(|error| Error::WebSocket(error.into()))?;
    Ok(ClientRequestBuilder::new(uri))
}

pub(super) async fn connect(config: &Config, request: Upgrade) -> Result<Socket, Error> {
    let socket_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MATCH_BODY_BYTES))
        .max_frame_size(Some(MAX_MATCH_BODY_BYTES));
    let (socket, _response) = tokio::time::timeout(
        config.connect_timeout(),
        connect_async_tls_with_config(request, Some(socket_config), false, Some(tls_connector()?)),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|error| match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => response
            .body()
            .as_deref()
            .and_then(|body| serde_json::from_slice::<ErrorEnvelope>(body).ok())
            .map_or_else(
                || Error::WebSocket(tokio_tungstenite::tungstenite::Error::Http(response)),
                |envelope| classify_envelope(&envelope),
            ),
        other => Error::WebSocket(other),
    })?;

    Ok(socket)
}

/// The TLS connector for `wss` hosts, trusting the webpki roots.
///
/// The crypto provider is chosen explicitly: rustls otherwise panics when no provider, or more
/// than one, is enabled through crate features across the dependency graph.
fn tls_connector() -> Result<Connector, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| Error::WebSocket(tokio_tungstenite::tungstenite::Error::Tls(error.into())))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Connector::Rustls(Arc::new(config)))
}

pub(super) async fn exchange(
    socket: &mut Socket,
    frame: Frame,
    timeout: Duration,
) -> Result<Frame, Error> {
    let message = match frame {
        Frame::Text(text) => Message::Text(text.into()),
        Frame::Binary(bytes) => Message::Binary(bytes.into()),
    };
    // Control frames must not extend the send-and-receive deadline.
    tokio::time::timeout(timeout, async {
        socket.send(message).await.map_err(Error::WebSocket)?;
        loop {
            match socket
                .next()
                .await
                .ok_or(Error::ConnectionClosed)?
                .map_err(Error::WebSocket)?
            {
                Message::Text(text) => return Ok(Frame::Text(text.to_string())),
                Message::Binary(bytes) => return Ok(Frame::Binary(bytes.into())),
                Message::Close(_) => return Err(Error::ConnectionClosed),
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}
