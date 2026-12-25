//! Replay group sender for race-condition tests.
//!
//! Every request gets its own fresh HTTP/1.1 connection. All connections are opened first, every
//! request is written except its final byte, and then the final bytes are released back to back,
//! so the server receives the complete requests within a fraction of a millisecond
//! ("last-byte synchronisation"). Targets are validated and DNS-pinned like ordinary Replay sends.
use axum::Json;
use futures_util::future::join_all;
use serde_json::{json, Value};
use std::{
    io::Read,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;

pub(crate) const MIN_GROUP: usize = 2;
pub(crate) const MAX_GROUP: usize = 30;
const MAX_RESPONSE: usize = 2_000_000;
/// Time for the partial requests to reach the server before the final bytes are released.
const SETTLE: Duration = Duration::from_millis(100);

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

fn header_allowed(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    super::http_sender::allowed_header(name) && lower != "accept-encoding"
}

/// The exact bytes sent for one request. Hop-by-hop and forwarding headers follow the Replay
/// rules; Host, Content-Length and Connection are set here so the framing is always unambiguous.
pub(crate) fn wire(data: &Value, url: &reqwest::Url) -> Result<Vec<u8>, String> {
    let method = data["method"].as_str().ok_or("method required")?;
    let host = url.host_str().ok_or("Missing host")?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let target = format!(
        "{}{}",
        url.path(),
        url.query().map(|q| format!("?{q}")).unwrap_or_default()
    );
    if target.chars().any(|c| c.is_control() || c == ' ') {
        return Err("Invalid request target".into());
    }
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in data["headers"]
        .as_object()
        .ok_or("headers must be an object")?
    {
        let value = value.as_str().ok_or("Header values must be strings")?;
        if name.contains("{{") || value.contains("{{") {
            return Err(format!("Unresolved variable in header {name}"));
        }
        reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
        reqwest::header::HeaderValue::from_str(value).map_err(|e| e.to_string())?;
        if header_allowed(name) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    let body = if ["GET", "HEAD"].contains(&method) {
        ""
    } else {
        data["body"].as_str().unwrap_or("")
    };
    if !body.is_empty() || !["GET", "HEAD", "OPTIONS", "TRACE", "DELETE"].contains(&method) {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    Ok(bytes)
}

async fn connect(url: &reqwest::Url) -> Result<Box<dyn Stream>, String> {
    let addresses = super::http_target::resolve(url).await?;
    let mut connected = None;
    for address in addresses {
        if let Ok(socket) = tokio::net::TcpStream::connect(address).await {
            connected = Some(socket);
            break;
        }
    }
    let socket = connected.ok_or("Cannot connect to target")?;
    let _ = socket.set_nodelay(true);
    if url.scheme() != "https" {
        return Ok(Box::new(socket));
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(proxy_core::trust::root_store())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from(
        url.host_str().unwrap().trim_matches(['[', ']']).to_owned(),
    )
    .map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Box::new(tls))
}

struct Head {
    status: u16,
    reason: String,
    fields: Vec<(String, String)>,
    body_start: usize,
}

fn parse_head(bytes: &[u8]) -> Result<Option<Head>, String> {
    let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes[..end]);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().unwrap_or("").starts_with("HTTP/1.") {
        return Err("The server did not answer with HTTP/1.x".into());
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or("Invalid response status")?;
    let reason = parts.next().unwrap_or("").to_string();
    let fields = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Ok(Some(Head {
        status,
        reason,
        fields,
        body_start: end + 4,
    }))
}

fn field<'a>(head: &'a Head, name: &str) -> Option<&'a str> {
    head.fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// The decoded body once the response is complete, or None while more bytes are needed.
fn body(
    head: &Head,
    bytes: &[u8],
    eof: bool,
    head_request: bool,
) -> Result<Option<Vec<u8>>, String> {
    let raw = &bytes[head.body_start..];
    if head_request || matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(Some(Vec::new()));
    }
    if field(head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        let mut offset = 0;
        loop {
            let Some(line) = raw[offset..].windows(2).position(|b| b == b"\r\n") else {
                return if eof {
                    Err("Incomplete chunked body".into())
                } else {
                    Ok(None)
                };
            };
            let size_text = std::str::from_utf8(&raw[offset..offset + line])
                .map_err(|_| "Invalid chunk size")?;
            let size = usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16)
                .map_err(|_| "Invalid chunk size")?;
            offset += line + 2;
            if size == 0 {
                return Ok(Some(out));
            }
            if offset.saturating_add(size).saturating_add(2) > raw.len() {
                return if eof {
                    Err("Incomplete chunked body".into())
                } else {
                    Ok(None)
                };
            }
            out.extend_from_slice(&raw[offset..offset + size]);
            offset += size + 2;
        }
    }
    if let Some(length) = field(head, "content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| "Invalid response Content-Length")?;
        if raw.len() >= length {
            return Ok(Some(raw[..length].to_vec()));
        }
        return if eof {
            Err("Incomplete response body".into())
        } else {
            Ok(None)
        };
    }
    Ok(eof.then(|| raw.to_vec()))
}

fn decode_body(head: &Head, body: Vec<u8>) -> Result<Vec<u8>, String> {
    let encoding = field(head, "content-encoding")
        .unwrap_or("identity")
        .to_ascii_lowercase();
    let mut out = Vec::new();
    let limit = MAX_RESPONSE as u64 + 1;
    match encoding.as_str() {
        "" | "identity" => return Ok(body),
        "gzip" | "x-gzip" => flate2::read::GzDecoder::new(&body[..])
            .take(limit)
            .read_to_end(&mut out),
        "deflate" => flate2::read::ZlibDecoder::new(&body[..])
            .take(limit)
            .read_to_end(&mut out),
        other => return Err(format!("Unsupported Content-Encoding in response: {other}")),
    }
    .map_err(|e| e.to_string())?;
    if out.len() > MAX_RESPONSE {
        return Err("Response exceeds the 2 MB limit.".into());
    }
    Ok(out)
}

async fn read_response(
    stream: &mut Box<dyn Stream>,
    head_request: bool,
    sent: Instant,
) -> Result<Value, String> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 16384];
    let mut head = None;
    loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        let eof = n == 0;
        if bytes.len() + n > MAX_RESPONSE + 65536 {
            return Err("Response exceeds the 2 MB limit.".into());
        }
        bytes.extend_from_slice(&chunk[..n]);
        if head.is_none() {
            head = parse_head(&bytes)?;
            // Skip interim 1xx responses.
            if let Some(h) = &head {
                if (100..=199).contains(&h.status) && h.status != 101 {
                    bytes.drain(..h.body_start);
                    head = None;
                    continue;
                }
            }
        }
        match &head {
            Some(h) => {
                if let Some(raw_body) = body(h, &bytes, eof, head_request)? {
                    let duration = sent.elapsed().as_millis() as u64;
                    let decoded = decode_body(h, raw_body)?;
                    let mut headers = serde_json::Map::new();
                    let mut cookies = Vec::new();
                    for (name, value) in &h.fields {
                        if name == "set-cookie" {
                            cookies.push(value.clone());
                        }
                        if name == "content-encoding" {
                            continue;
                        }
                        let joined = match headers.get(name).and_then(Value::as_str) {
                            Some(previous) => format!("{previous}, {value}"),
                            None => value.clone(),
                        };
                        headers.insert(name.clone(), json!(joined));
                    }
                    return Ok(json!({
                        "ok": true,
                        "status": h.status,
                        "statusText": h.reason,
                        "duration": duration,
                        "size": decoded.len(),
                        "responseHeaders": headers,
                        "setCookies": cookies,
                        "responseBody": String::from_utf8_lossy(&decoded),
                    }));
                }
            }
            None if eof => return Err("The connection closed before a response arrived".into()),
            None => {}
        }
        if eof {
            return Err("Incomplete response".into());
        }
    }
}

/// Send one request whose target is written exactly as given (no dot-segment or percent-encoding
/// normalization), for scan templates. Framing headers are always set here; `Host` may be overridden.
pub(crate) async fn send_exact(url: &reqwest::Url, method: &str, target: &str, headers: &[(String, String)], body: &str, timeout: Duration) -> Result<Value, String> {
    if !target.starts_with('/') || target.bytes().any(|c| c <= b' ' || c >= 0x7f) {
        return Err("Invalid request target".into());
    }
    let host = url.host_str().ok_or("Missing host")?;
    let authority = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let host_header = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, v)| v.as_str()).unwrap_or(&authority);
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (name, value) in headers {
        reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("Invalid header name: {name}"))?;
        reqwest::header::HeaderValue::from_str(value).map_err(|_| format!("Invalid value for header {name}"))?;
        if !["host", "connection", "content-length", "transfer-encoding", "accept-encoding", "expect", "upgrade", "te", "trailer", "keep-alive"].contains(&name.to_ascii_lowercase().as_str()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    reqwest::header::HeaderValue::from_str(host_header).map_err(|_| "Invalid Host header")?;
    if !body.is_empty() || ["POST", "PUT", "PATCH"].contains(&method) {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    let exchange = async {
        let mut stream = connect(url).await?;
        let sent = Instant::now();
        stream.write_all(&bytes).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        read_response(&mut stream, method == "HEAD", sent).await
    };
    tokio::time::timeout(timeout, exchange).await.unwrap_or_else(|_| Err("Request timed out".into()))
}

struct Slot {
    stream: Option<Box<dyn Stream>>,
    wire: Vec<u8>,
    head_request: bool,
    timeout: Duration,
    error: Option<String>,
    sent: Option<Instant>,
}

async fn run(requests: &[Value]) -> Value {
    // 1. Validate and build every request before opening any connection.
    let mut slots = Vec::with_capacity(requests.len());
    let mut urls = Vec::with_capacity(requests.len());
    for data in requests {
        let prepared = super::http_sender::validate(data)
            .and_then(|(url, timeout)| wire(data, &url).map(|bytes| (url, timeout, bytes)));
        match prepared {
            Ok((url, timeout, bytes)) => {
                slots.push(Slot {
                    stream: None,
                    wire: bytes,
                    head_request: data["method"] == "HEAD",
                    timeout: Duration::from_millis(timeout),
                    error: None,
                    sent: None,
                });
                urls.push(Some(url));
            }
            Err(error) => {
                slots.push(Slot {
                    stream: None,
                    wire: Vec::new(),
                    head_request: false,
                    timeout: Duration::from_secs(1),
                    error: Some(error),
                    sent: None,
                });
                urls.push(None);
            }
        }
    }
    // 2. Open every connection in parallel.
    let connections = join_all(urls.iter().zip(&slots).map(|(url, slot)| {
        let timeout = slot.timeout;
        async move {
            match url {
                Some(url) => tokio::time::timeout(timeout, connect(url))
                    .await
                    .unwrap_or_else(|_| Err("Connection timed out".into())),
                None => Err(String::new()),
            }
        }
    }))
    .await;
    for (slot, connection) in slots.iter_mut().zip(connections) {
        match connection {
            Ok(stream) => slot.stream = Some(stream),
            Err(error) if slot.error.is_none() => slot.error = Some(error),
            Err(_) => {}
        }
    }
    // 3. Write everything except the final byte.
    for slot in slots.iter_mut() {
        let Some(stream) = slot.stream.as_mut() else {
            continue;
        };
        let split = slot.wire.len() - 1;
        let written = async {
            stream.write_all(&slot.wire[..split]).await?;
            stream.flush().await
        }
        .await;
        if let Err(error) = written {
            slot.error = Some(error.to_string());
            slot.stream = None;
        }
    }
    tokio::time::sleep(SETTLE).await;
    // 4. Release the final bytes back to back.
    for slot in slots.iter_mut() {
        let Some(stream) = slot.stream.as_mut() else {
            continue;
        };
        let last = &slot.wire[slot.wire.len() - 1..];
        match async {
            stream.write_all(last).await?;
            stream.flush().await
        }
        .await
        {
            Ok(()) => slot.sent = Some(Instant::now()),
            Err(error) => {
                slot.error = Some(error.to_string());
                slot.stream = None;
            }
        }
    }
    let first = slots.iter().filter_map(|s| s.sent).min();
    let last = slots.iter().filter_map(|s| s.sent).max();
    // 5. Read every response in parallel.
    let results = join_all(slots.iter_mut().map(|slot| async move {
        let offset = match (slot.sent, first) {
            (Some(sent), Some(first)) => json!(sent.duration_since(first).as_micros() as u64),
            _ => Value::Null,
        };
        let mut result = match (slot.stream.as_mut(), slot.sent) {
            (Some(stream), Some(sent)) => {
                tokio::time::timeout(slot.timeout, read_response(stream, slot.head_request, sent))
                    .await
                    .unwrap_or_else(|_| Err("Request timed out".into()))
                    .unwrap_or_else(|error| json!({"ok": false, "error": error}))
            }
            _ => json!({"ok": false, "error": slot.error.clone().unwrap_or_else(|| "Request was not sent".into())}),
        };
        result["sentOffsetMicros"] = offset;
        result
    }))
    .await;
    let spread = match (first, last) {
        (Some(first), Some(last)) => json!(last.duration_since(first).as_micros() as u64),
        _ => Value::Null,
    };
    json!({"ok": true, "mode": "last-byte-sync", "spreadMicros": spread, "results": results})
}

pub async fn send_group(Json(data): Json<Value>) -> Json<Value> {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    let Some(requests) = data["requests"].as_array() else {
        return Json(json!({"ok": false, "error": "requests must be a list"}));
    };
    if !(MIN_GROUP..=MAX_GROUP).contains(&requests.len()) {
        return Json(
            json!({"ok": false, "error": format!("A group sends between {MIN_GROUP} and {MAX_GROUP} requests")}),
        );
    }
    let Ok(_permit) = SLOTS.get_or_init(|| Semaphore::new(2)).try_acquire() else {
        return Json(json!({"ok": false, "error": "Another group send is already running"}));
    };
    let limit = requests
        .iter()
        .filter_map(|r| r["timeout"].as_u64())
        .max()
        .unwrap_or(30000)
        .min(30000)
        + 5000;
    Json(
        tokio::time::timeout(Duration::from_millis(limit), run(requests))
            .await
            .unwrap_or_else(|_| json!({"ok": false, "error": "Group send timed out"})),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn wire_sets_framing_and_drops_hop_by_hop_headers() {
        let url = reqwest::Url::parse("http://127.0.0.1:8088/redeem?code=A B").unwrap();
        let data = json!({"method":"POST","url":url.as_str(),"headers":{"Content-Type":"application/json","Host":"evil","Connection":"keep-alive","Accept-Encoding":"gzip","X-Forwarded-For":"1.2.3.4","Content-Length":"999"},"body":"{\"a\":1}","timeout":2000});
        let text = String::from_utf8(wire(&data, &url).unwrap()).unwrap();
        assert!(text.starts_with("POST /redeem?code=A%20B HTTP/1.1\r\nHost: 127.0.0.1:8088\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));
        assert!(text.ends_with("Accept-Encoding: identity\r\nConnection: close\r\n\r\n{\"a\":1}"));
        for banned in ["evil", "keep-alive", "gzip", "1.2.3.4", "999"] {
            assert!(!text.contains(banned), "{banned}");
        }
        let get =
            json!({"method":"GET","url":url.as_str(),"headers":{},"body":"ignored","timeout":2000});
        let text = String::from_utf8(wire(&get, &url).unwrap()).unwrap();
        assert!(!text.contains("Content-Length") && text.ends_with("\r\n\r\n"));
        let unresolved = json!({"method":"GET","url":url.as_str(),"headers":{"Authorization":"Bearer {{token}}"},"body":"","timeout":2000});
        assert!(wire(&unresolved, &url).is_err());
    }

    #[test]
    fn parses_chunked_and_length_bodies() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let head = parse_head(chunked).unwrap().unwrap();
        assert_eq!(
            body(&head, chunked, false, false).unwrap().unwrap(),
            b"abcde"
        );
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab";
        let head = parse_head(partial).unwrap().unwrap();
        assert_eq!(body(&head, partial, false, false).unwrap(), None);
        assert!(body(&head, partial, true, false).is_err());
        assert!(parse_head(b"SSH-2.0\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn releases_requests_together_and_keeps_order() {
        // A tiny server that records when each request became complete.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let arrivals = Arc::new(Mutex::new(Vec::<Instant>::new()));
        let seen = arrivals.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = socket.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buffer.extend_from_slice(&chunk[..n]);
                        if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    seen.lock().unwrap().push(Instant::now());
                    let text = String::from_utf8_lossy(&buffer).to_string();
                    let path = text.split(' ').nth(1).unwrap().to_string();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{path}",
                        path.len()
                    );
                    socket.write_all(reply.as_bytes()).await.unwrap();
                });
            }
        });
        let requests: Vec<Value> = (0..5)
            .map(|i| json!({"method":"GET","url":format!("http://{addr}/r{i}"),"headers":{},"body":"","timeout":3000}))
            .collect();
        let result = send_group(Json(json!({ "requests": requests }))).await.0;
        assert_eq!(result["ok"], true, "{result}");
        for (i, item) in result["results"].as_array().unwrap().iter().enumerate() {
            assert_eq!(item["status"], 200, "{item}");
            assert_eq!(item["responseBody"], format!("/r{i}"));
        }
        let times = arrivals.lock().unwrap().clone();
        assert_eq!(times.len(), 5);
        let spread = times
            .iter()
            .max()
            .unwrap()
            .duration_since(*times.iter().min().unwrap());
        assert!(
            spread < Duration::from_millis(50),
            "requests completed {spread:?} apart"
        );
        server.abort();
    }

    #[tokio::test]
    async fn rejects_bad_groups_and_reports_per_request_errors() {
        let one = json!({"requests":[{"method":"GET","url":"http://127.0.0.1:1/","headers":{},"body":"","timeout":1000}]});
        assert_eq!(send_group(Json(one)).await.0["ok"], false);
        let mixed = json!({"requests":[
            {"method":"GET","url":"file:///etc/passwd","headers":{},"body":"","timeout":1000},
            {"method":"GET","url":"http://127.0.0.1:1/","headers":{},"body":"","timeout":1000}
        ]});
        let result = send_group(Json(mixed)).await.0;
        assert_eq!(result["ok"], true);
        for item in result["results"].as_array().unwrap() {
            assert_eq!(item["ok"], false);
            assert!(
                item["error"].as_str().is_some_and(|e| !e.is_empty()),
                "{item}"
            );
        }
    }
}
