//! Browser WebSocket I/O for a single assignment and match.

use std::{cell::RefCell, rc::Rc, time::Duration};

use flamingo_verifier_api_types::{MAX_MATCH_BODY_BYTES, MAX_MATCH_RESPONSE_BYTES};
use futures_channel::oneshot;
use futures_util::future::{Either, select};
use gloo_timers::future::TimeoutFuture;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{BinaryType, Event, MessageEvent, WebSocket};
use web_time::Instant;

use super::{Frame, websocket_url};
use crate::{Config, Error};

pub(super) type Upgrade = url::Url;

pub fn build_request(config: &Config) -> Result<Upgrade, Error> {
    let url = websocket_url(config.host_url())?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if (url.scheme() != "wss" && !local)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::InvalidConfig {
            attribute: "host_url".to_owned(),
            reason: "expected HTTPS (HTTP only on loopback) without credentials, query or fragment"
                .to_owned(),
        });
    }
    Ok(url)
}

#[derive(Debug)]
pub(super) struct Socket {
    ws: WebSocket,
    pending: Rc<RefCell<Option<oneshot::Sender<Event>>>>,
    _listener: Closure<dyn FnMut(Event)>,
}

pub(super) async fn connect(config: &Config, request: Upgrade) -> Result<Socket, Error> {
    let start = Instant::now();
    let ws = WebSocket::new(request.as_str()).map_err(|_| Error::WebSocket("create"))?;
    ws.set_binary_type(BinaryType::Arraybuffer);

    // Each phase expects exactly one event. A second message, including one while the
    // caller prepares its request, closes the socket without buffering another payload.
    let (sender, receiver) = oneshot::channel::<Event>();
    let pending = Rc::new(RefCell::new(Some(sender)));
    let next = Rc::clone(&pending);
    let socket = ws.clone();
    let listener = Closure::new(move |event: Event| {
        if let Some(sender) = next.borrow_mut().take() {
            // A dropped receiver already tears down the connection.
            let _ = sender.send(event);
        } else if event.type_() == "message" {
            let _ = socket.close();
        }
    });
    let callback = Some(listener.as_ref().unchecked_ref());
    ws.set_onopen(callback);
    ws.set_onmessage(callback);
    ws.set_onerror(callback);
    ws.set_onclose(callback);
    let socket = Socket {
        ws,
        pending,
        _listener: listener,
    };
    let event = receive(receiver, start, config.connect_timeout()).await?;
    if event.type_() != "open" {
        return Err(Error::MalformedMessage);
    }
    Ok(socket)
}

#[expect(
    clippy::needless_pass_by_ref_mut,
    reason = "only one exchange may be pending"
)]
pub(super) async fn exchange(
    socket: &mut Socket,
    frame: Frame,
    timeout: Duration,
) -> Result<Frame, Error> {
    let start = Instant::now();
    if socket.ws.ready_state() != WebSocket::OPEN {
        return Err(Error::ConnectionClosed);
    }
    if socket.ws.buffered_amount() != 0 {
        return Err(Error::WebSocket("pending send"));
    }
    let (sender, receiver) = oneshot::channel();
    socket.pending.replace(Some(sender));
    let expects_binary = matches!(frame, Frame::Binary(_));
    match frame {
        Frame::Text(text) => socket.ws.send_with_str(&text),
        Frame::Binary(bytes) => socket.ws.send_with_u8_array(&bytes),
    }
    .map_err(|_| Error::WebSocket("send"))?;

    let event = receive(receiver, start, timeout).await?;
    let data = event
        .dyn_into::<MessageEvent>()
        .map_err(|_| Error::MalformedMessage)?
        .data();
    if let Some(text) = data.dyn_ref::<js_sys::JsString>() {
        // Check UTF-16 length before copying, then enforce the wire limit in UTF-8.
        if text.length() as usize > MAX_MATCH_BODY_BYTES {
            return Err(Error::MalformedMessage);
        }
        let text = text.as_string().ok_or(Error::MalformedMessage)?;
        if text.len() > MAX_MATCH_BODY_BYTES {
            return Err(Error::MalformedMessage);
        }
        Ok(Frame::Text(text))
    } else if let Some(buffer) = data.dyn_ref::<js_sys::ArrayBuffer>() {
        if !expects_binary {
            return Err(Error::MalformedMessage);
        }
        if buffer.byte_length() as usize > MAX_MATCH_RESPONSE_BYTES {
            return Err(Error::MalformedResult);
        }
        Ok(Frame::Binary(js_sys::Uint8Array::new(buffer).to_vec()))
    } else {
        Err(Error::MalformedMessage)
    }
}

async fn receive(
    receiver: oneshot::Receiver<Event>,
    start: Instant,
    timeout: Duration,
) -> Result<Event, Error> {
    let remaining = timeout.saturating_sub(start.elapsed());
    // Browser timers take a signed 32-bit delay in milliseconds.
    let millis = u32::try_from(remaining.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX);
    let timer = TimeoutFuture::new(millis.min(i32::MAX as u32));
    let event = match select(receiver, timer).await {
        Either::Left((result, _)) => result.map_err(|_| Error::ConnectionClosed)?,
        Either::Right(_) => return Err(Error::Timeout),
    };
    if start.elapsed() >= timeout {
        return Err(Error::Timeout);
    }
    match event.type_().as_str() {
        "error" => Err(Error::WebSocket("connection")),
        "close" => Err(Error::ConnectionClosed),
        _ => Ok(event),
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        // Teardown is best effort, including when the peer has already closed.
        let _ = self.ws.close();
    }
}
