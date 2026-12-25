[← Back to README](../README.md)

# Capturing traffic

1. Start Slurp and open the authenticated startup URL.
2. Select a saved workspace or a temporary session. Temporary history is kept in memory and is lost when Slurp stops.
3. The quickest way: click **Open browser** in the header. Slurp launches Chrome, Chromium, Edge or Brave with its own profile, proxied through the listener and trusting the Slurp CA for that browser only, so you can skip steps 4 and 5. **Settings → Slurp browser** also opens it on a start page. Set `SLURP_BROWSER_PATH` to pick another Chromium-based browser. Chrome's own background requests (New Tab page content, omnibox suggestions, model downloads, Safe Browsing and account checks) are turned off in that profile or kept out of HTTP History, so the history only shows the sites you visit.
4. Otherwise, configure your browser or HTTP client to use `127.0.0.1:8888` as its HTTP/HTTPS proxy, or use the listener address shown in Settings.
5. For HTTPS and WSS, download Slurp's CA certificate from **CA certificate** in the header or **Settings → HTTPS CA certificate**, then install and trust it in the client or its operating system.
6. Browse your target and inspect captured requests in **HTTP History**. Open its **WebSocket** tab for WS/WSS connections and frames.
7. Enable request or response interception in **Intercept** when you need to hold traffic. Right-click a captured request to send it to Replay or copy it as cURL.

Test an HTTPS capture on macOS/Linux:

```sh
curl --proxy http://127.0.0.1:8888 \
  --cacert "$HOME/.slurp/ca.crt" \
  https://httpbin.org/get
```

On Windows PowerShell:

```powershell
curl.exe --proxy http://127.0.0.1:8888 --cacert "$env:USERPROFILE\.slurp\ca.crt" https://httpbin.org/get
```

Some clients bypass proxies for localhost. To capture a local service explicitly:

```sh
curl --noproxy "" --proxy http://127.0.0.1:8888 http://127.0.0.1:8088/
```

## Reverse proxy

When a client cannot be given a proxy at all, run Slurp in front of the server instead: a **reverse proxy** listens on
an address and forwards every request to one fixed upstream, capturing it like any other traffic. Open
**Settings → Reverse proxies**, enter a listen address (for example `127.0.0.1:9000`) and an upstream
(`https://api.example.com`), and change the client's URL to the listener.

```sh
curl http://127.0.0.1:9000/v1/status      # captured, and forwarded to https://api.example.com/v1/status
```

- The upstream is `http://host[:port]` or `https://host[:port]`; the request path and query are kept.
- By default the upstream's own host is sent as `Host`, which virtual hosts and most APIs need. Choose **Keep the client's Host header** to send the address the client used.
- **Serve HTTPS on the listener** terminates TLS with a certificate signed by the Slurp CA for the name the client asks for, so the client must trust the CA. A client that connects by IP address gets a certificate for that address.
- Rules are saved in `~/.slurp/reverse-proxies.json` and start with Slurp; turn one off to free its port. A rule that cannot bind its address shows the error and is not lost.
- Interception, Replay, scans and WebSocket upgrades work as for proxied traffic. Redirects and cookies that name the upstream are passed through unchanged.
- A reverse proxy has no authentication. Keep it on `127.0.0.1` unless the network is trusted. A rule whose upstream is another Slurp reverse proxy listener is refused, so it cannot loop.

## SOCKS5

The proxy port also speaks **SOCKS5** (no authentication, `CONNECT` only), for tools that cannot use an HTTP proxy.
There is nothing to configure: point the client at the same address.

```sh
curl --socks5-hostname 127.0.0.1:8888 --cacert "$HOME/.slurp/ca.crt" https://httpbin.org/get
```

After the SOCKS handshake Slurp looks at the first bytes the client sends:

- **TLS** is decrypted and captured like `CONNECT` (the client still has to trust Slurp's CA). When the client sends an IP address instead of a name, as `--socks5` does with local DNS, Slurp uses the name in the TLS handshake (SNI).
- **Plain HTTP** is captured.
- **Anything else** (SSH, databases, mail, TLS that is not HTTP) is relayed unchanged and is not captured. Protocols where the server speaks first wait about one second before being relayed.

UDP (`UDP ASSOCIATE`, so QUIC/HTTP3 and DNS over SOCKS) and `BIND` are not supported. Certificate-pinned apps still reject Slurp's CA. Like the HTTP proxy, the SOCKS listener has no authentication, so keep it on `127.0.0.1` unless the network is trusted.

Slurp creates its CA and local data under `~/.slurp/` on macOS/Linux or `%USERPROFILE%\.slurp\` on Windows. Keep `ca.key` and `api-token` private. Only install the public `ca.crt` in client trust stores.

## Servers with a private CA

Slurp verifies the certificate of every server it connects to and never turns verification off. For an internal
site, a development or staging server, or a network that re-signs TLS with a corporate CA, trust that CA instead:

- **Settings → Trusted upstream CAs → Add CA certificate** (PEM, `.crt` or `.cer`). It takes effect immediately.
- or place PEM files in `~/.slurp/trusted-cas/` (restart, or add through Settings),
- or set `SLURP_UPSTREAM_CA_FILE=/path/ca.pem[,/path/other.pem]` (read-only, listed in Settings),
- or switch on **Also trust this computer's certificate store** (or `SLURP_UPSTREAM_TRUST_SYSTEM=1`) to use the CAs already installed in the operating system.

The trusted CAs apply to the proxy, Replay, Flows, Intruder, Authorization Matrix and scans. A self-signed server
certificate can be trusted the same way. Only add CAs you trust: any certificate they sign is accepted. For a
capture client talking to a server with a private CA, pass `slurp client --ca-cert ca.pem`.

## Remote capture

Run the UI and storage on a server (for example a VPS) and capture on any number of other machines.
Each client proxies traffic locally, with its own CA and its own IP address, and uploads it to the workspace
chosen when the client was created.

On the server (put a TLS reverse proxy such as Caddy or nginx in front; Slurp refuses to listen on a
public address without HTTPS):

```bash
slurp server --bind 127.0.0.1:5174 --public-url https://slurp.example.com
```

Open the printed UI link, go to **Workspaces → Capture clients → Add client**, choose the workspace, and copy
the generated command to the other machine:

```bash
SLURP_CLIENT_TOKEN=slurp_c_… slurp client --server https://slurp.example.com --scope api.example.com,*.example.com
```

If the server's certificate comes from a private CA, add `--ca-cert ca.pem`.

Then point the browser or tool at the client's proxy (`http://127.0.0.1:8888`) and trust the CA it prints.

- A client must say what to upload: `--scope host,*.domain` or `--all`. Traffic outside the scope never leaves the machine.
- `--redact` masks `Authorization`, `Cookie` and token-like header values before upload.
- Tokens are bound to one workspace, can only upload, and can be revoked from the UI. Only their hashes are stored on the server.
- If the server or network is down, traffic is kept in a local spool and uploaded when it returns.
- Clients refuse plain `http://` servers except on this machine (override with `--allow-insecure-http`).
- Uploaded traffic is not scanned by the automatic audits, which run only on traffic captured by a local proxy.
- Not forwarded yet: WebSocket traffic and interception. Replay and scans run on the server, from the server's network.

Anyone holding the UI token can send requests from the server's network, so keep the UI link private.
