# 🕳️ Wormhole

**HTTP tunnels and request inspection for local development and webhook debugging.**

Run your own relay. The client defaults to `localhost:7000`. Public access requires a reachable relay and routing.

[![CI](https://github.com/lucientong/wormhole/actions/workflows/ci.yml/badge.svg)](https://github.com/lucientong/wormhole/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/lucientong/wormhole)](https://goreportcard.com/report/github.com/lucientong/wormhole)
[![Go Reference](https://pkg.go.dev/badge/github.com/lucientong/wormhole.svg)](https://pkg.go.dev/github.com/lucientong/wormhole)
[![codecov](https://codecov.io/gh/lucientong/wormhole/branch/master/graph/badge.svg)](https://codecov.io/gh/lucientong/wormhole)
[![Release](https://img.shields.io/github/v/release/lucientong/wormhole)](https://github.com/lucientong/wormhole/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/lucientong/wormhole)](go.mod)
[![License](https://img.shields.io/github/license/lucientong/wormhole)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/lucientong/wormhole)](https://hub.docker.com/r/lucientong/wormhole)
[![GitHub Downloads](https://img.shields.io/github/downloads/lucientong/wormhole/total)](https://github.com/lucientong/wormhole/releases)

**[中文文档](README_zh.md)**

## Features

- **Visitor access** — optional per-tunnel credentials for HTTP and WebSocket requests
- 🔒 **Secure** — TLS encryption with Let's Encrypt auto-certificates
- 🌐 **HTTP/HTTPS** — Full HTTP support with Host-based routing
- 🔌 **TCP Tunnels** — Support for any TCP protocol (gRPC, WebSocket, etc.)
- 📊 **Inspector** — Built-in traffic inspection UI with real-time WebSocket streaming
- 🤝 **P2P** — NAT traversal and direct peer-to-peer connections with end-to-end encryption (X25519 + AES-256-GCM); `wormhole connect` lets two clients exchange real traffic fully server-relay-free
- 🔑 **Auth & RBAC** — HMAC-SHA256 team tokens with role-based access control
- 📋 **Audit Logs** — Structured audit event log with SQLite persistence and CSV/JSON export API
- 📁 **Declarative Config** — YAML config file (client and server), multi-tunnel, SIGHUP hot-reload, `wormhole tunnels list/create/delete`
- 🐳 **Docker Ready** — Easy deployment with Docker and systemd

## Quick Start

### Installation

**For v0.8.2, upgrade clients before the relay.** Read the [upgrade notes](CHANGELOG.md#v082) before enabling visitor access or retrying failed requests.

Download the matching archive and `checksums.txt` from [GitHub Releases](https://github.com/lucientong/wormhole/releases). Compare the SHA-256 digest before extracting. For example, on Linux amd64, after v0.8.2 is published:

```sh
file=wormhole_0.8.2_linux_x86_64.tar.gz
awk -v f="$file" '$2 == f { print $1 "  " f }' checksums.txt | sha256sum -c - &&
  tar -xzf "$file" && ./wormhole version
```

Linux and macOS archives support x86_64 and arm64. Windows ships an x86_64 ZIP. For DEB/RPM read the [systemd path note](#systemd) first. Homebrew follows the tap's current version (`brew install lucientong/tap/wormhole`). The Docker image `lucientong/wormhole:0.8.2` arrives separately after the release job succeeds.

The release archives and Linux packages embed the release version. The Docker build currently uses the default binary version (`dev`). Verify the image tag and digest. A plain `go install` also omits the release linker flags.

To build the full Inspector UI from the release source use Go 1.26.12, Node.js 20 and Make. `go install github.com/lucientong/wormhole/cmd/wormhole@v0.8.2` uses the fallback UI.

```sh
git clone --branch v0.8.2 https://github.com/lucientong/wormhole.git
cd wormhole && make build
./dist/wormhole version
```

### Try it on loopback

Run each command in a separate terminal. Use an empty directory with test files for Python. This example allows local visitors without credentials.

```sh
wormhole server --host 127.0.0.1 --port 17000 --http-port 8081
python3 -m http.server 9000 --bind 127.0.0.1
wormhole client --server 127.0.0.1:17000 --local 9000 --subdomain demo --p2p=false
```

Use the configured HTTP port even if the reported URL omits it.

```sh
curl --noproxy '*' -H 'Host: demo.localhost' http://127.0.0.1:8081/
```

### Usage

```bash
# Expose local port 8080
wormhole 8080

# Or with explicit client command
wormhole client --local 8080

# Connect to a specific server
wormhole client --server tunnel.example.com:7000 --tls --local 8080

# Request a specific subdomain
wormhole client --local 8080 --subdomain myapp

# Enable traffic inspector
wormhole client --local 8080 --inspector 4040

# Expose a TCP service (e.g. database)
wormhole client --protocol tcp --local 3306

# Use custom hostname routing
wormhole client --protocol http --hostname api.example.com --local 8080

# Disable P2P mode (use relay only)
wormhole client --local 8080 --p2p=false

# Diagnose your NAT type before relying on P2P (no server needed)
wormhole nat-check

# Load multi-tunnel config from YAML file (hot-reload with SIGHUP)
wormhole client --config ~/.wormhole/tunnels.yaml --ctrl-port 7100

# List active tunnels via local control API
wormhole tunnels list --ctrl-port 7100

# Login via OIDC Device Code Flow
wormhole login --issuer https://accounts.google.com --client-id <id>

# Direct client-to-client P2P (bypasses the relay entirely): peer A exposes,
# peer B connects straight to peer A's subdomain over the hole-punched UDP
# channel — the server only does signaling, no traffic ever touches it
wormhole client --local 8080 --subdomain peer-a   # on peer A
wormhole connect peer-a --local 9090               # on peer B
```

These examples assume a running relay. Use verified TLS for remote connections.

## Architecture

> 📖 For detailed protocol design and system architecture, see [Architecture Guide](docs/architecture.md).

```
┌─────────────────┐         ┌─────────────────┐         ┌─────────────────┐
│   Your Users    │   HTTP  │  Wormhole       │  Tunnel │  Your Local     │
│   (Internet)    │ ──────► │  Server (VPS)   │ ──────► │  Service :8080  │
└─────────────────┘         └─────────────────┘         └─────────────────┘
                                    │
                            ┌───────┴───────┐
                            │ TLS + Routing │
                            │ + Port Alloc  │
                            └───────────────┘
```

### Key Design

- **Multiplexed Tunnel**: A single TCP connection carries multiple logical streams (control, HTTP requests, heartbeats) via a custom binary frame protocol
- **Host-based Routing**: Server routes incoming HTTP requests to the correct client based on `Host` header and subdomain
- **Inspector**: Client-side HTTP traffic capture with a real-time web UI (WebSocket push + REST API)
- **P2P**: STUN-based NAT discovery (IPv4/IPv6 dual-stack) + UDP hole punching for direct connections, with automatic relay fallback
- **Auth**: HMAC-SHA256 token signing with role-based access control (admin/member/viewer), pre-shared token mode for quick setup
- **OIDC**: OIDC Discovery + JWKS JWT validation; OAuth2 Device Code Flow for CLI-based login; credentials persisted to `~/.wormhole/credentials.json`
- **Audit Log**: Structured events (auth, tunnel, P2P) stored in memory (ring buffer) or SQLite; queryable via Admin API with CSV/JSON export
- **Multi-Tunnel Config**: YAML config file with multiple tunnel definitions (client and server, via `--config`/`-c`); SIGHUP triggers diff-based hot-reload; local control API (`--ctrl-port`) for `wormhole tunnels list/create/delete` — add or remove tunnels on a running client without a restart
- **Redis routing**: Pluggable `StateStore` interface; in-memory (single-node) or Redis backend; cluster heartbeat re-registers (TTL-refreshes) every active route so long-lived tunnels never expire out of Redis; subdomain/hostname/path routes all indexed cluster-wide; `--cluster-secret` authenticates inter-node proxy traffic; `--persistence redis` shares team/token-revocation state across nodes for instant cross-node logout; `/health` reports live Redis connectivity; TCP tunnels remain node-local under HA (see [architecture doc](docs/architecture.md#ha--multi-node-control-plane))
- **Resource Limits & Version Negotiation**: `--max-concurrent-streams`/`--max-streams-per-client` cap in-flight data-plane streams (global + per-client) to bound resource usage under load; `--min-client-version` rejects clients below a configured semantic version; the server advertises its real feature set (`p2p`/`multi-tunnel`/`cluster`/`audit`, etc.) during auth and the client gates optional behavior (like sending a P2P offer) on what the server actually supports, rather than assuming
- **Hot-Path Allocation Pooling**: the tunnel multiplexer's data-send path and every bidirectional proxy loop (HTTP response body, WebSocket, TCP tunnel, `wormhole connect`) reuse pooled scratch buffers instead of allocating fresh ones per write/connection, measurably cutting per-operation allocations under load (see [architecture doc](docs/architecture.md#hot-path-performance))
- **Context-Aware Shutdown**: the server's root lifecycle context is canceled as the first step of `Shutdown()`, so operations blocked deep in the handler tree (auth handshake, TCP port allocation, P2P peer notification) unblock immediately instead of waiting out their own fixed timeouts; `tunnel.Stream` gained cancelable `ReadContext`/`WriteContext` variants, used consistently by every control-plane RPC on both server and client (auth, register, ping, stats, close, P2P offer/result), with zero added cost on the plain `Read`/`Write` data-plane hot path (see [architecture doc](docs/architecture.md#reliability--protocol-safeguards))

### Components

- **wormhole-server**: Runs on a VPS with public IP, handles routing and TLS
- **wormhole-client**: Runs locally, connects to server and forwards traffic

## Server Deployment

### Docker (Recommended)

Compose publishes ports 7000 and 80 without authentication by default. Restrict access before starting. Build from this checkout. The admin API listens only on `127.0.0.1:7001` inside the container.

```bash
VERSION=local docker compose -f deployments/docker/docker-compose.yml up --build -d
```

For public use, enable authentication and TLS. The alternative below uses the locally built image. Stop the Compose service first to free port 7000. Supply a stable `WORMHOLE_AUTH_SECRET` securely and keep the certificate and key outside the build context.

```bash
docker run -d --cap-drop ALL --security-opt no-new-privileges:true \
  -p 7000:7000 -p 443:8080 -v wormhole-data:/data \
  -v /etc/wormhole/certs:/certs:ro -e WORMHOLE_AUTH_SECRET \
  lucientong/wormhole:local server --http-port 8080 --domain tunnel.example.com \
  --tls --cert /certs/fullchain.pem --key /certs/privkey.pem --require-auth \
  --persistence sqlite --persistence-path /data/wormhole.db \
  --audit --audit-persistence sqlite --audit-path /data/audit.db
```

The non-root `wormhole` user needs write access to `/data` and read access to the certificate and key. Check ownership on existing volumes and bind mounts. Compose stores audit events in `/data/audit.db`. The auth store uses `/data/wormhole.db` only with `--require-auth` and an HMAC secret. Enable TLS on clients too. Native ACME HTTP-01 needs a separate listener on container port 80. Mapping to 8080 alone cannot provide it. Use manual certificates here.

### Systemd

**DEB/RPM** install `/usr/bin/wormhole`. The bundled unit calls `/usr/local/bin/wormhole`. Before starting it, create the `wormhole` system user and group if absent. Edit the installed unit to use `/usr/bin/wormhole`, preserving all server arguments. Inspect `systemctl cat wormhole-server` and run `sudo systemctl daemon-reload` after editing. Recheck the path on upgrade. The manual steps below assume an extracted binary and a source checkout.

Replace the example domain and email in the unit. HTTPS uses 443 and ACME uses 80. State lives under `/var/lib/wormhole`. Configure `--require-auth` and an HMAC secret before exposing the service.

```bash
# Install binary
sudo cp wormhole /usr/local/bin/

# Create user
sudo useradd -r -U -s /bin/false wormhole

# Install service file
sudo cp deployments/systemd/wormhole-server.service /etc/systemd/system/

# Start service
sudo systemctl daemon-reload
sudo systemctl enable wormhole-server
sudo systemctl start wormhole-server
```

### Manual

Set a private random `WORMHOLE_AUTH_SECRET` in the server environment first. Reserve port 80 for AutoTLS.

```bash
wormhole server \
  --port 7000 \
  --domain tunnel.example.com \
  --http-port 443 --tls --require-auth
```

### Server Config File

Instead of a long flag invocation, the server can load its config from a YAML file (`--config` / `-c`), mirroring the client's `--config` file:

```yaml
# server.yml
listen_addr: :7000
http_addr: :443
admin_addr: 127.0.0.1:7001
domain: tunnel.example.com

tls:
  enabled: true

require_auth: true
auth_secret: REPLACE_WITH_A_PRIVATE_RANDOM_SECRET

max_concurrent_streams: 10000
max_streams_per_client: 500

persistence:
  type: sqlite

audit:
  enabled: true
  persistence: sqlite
  retention_days: 90
```

```bash
wormhole server -c server.yml
```

With `--config` the file and defaults supply server settings. Other server flags and their environment fallbacks are ignored. Replace the example secret with a private random value, restrict the file to the service user and reserve port 80 for AutoTLS.

## Configuration

### Client Options

| Flag | Description | Default |
|------|-------------|---------|
| `--server` | Server address | `localhost:7000` |
| `--local` | Local port to expose | — |
| `--local-host` | Local host to forward to | `127.0.0.1` |
| `--subdomain` | Request specific subdomain | Auto-generated |
| `--token` | Team token for auth | None |
| `--inspector` | Inspector UI port | 0 (disabled) |
| `--inspector-host` | Host for inspector UI | `127.0.0.1` |
| `--p2p` | Enable P2P direct connection | true |
| `--tls` | Enable TLS for server connection | false |
| `--tls-insecure` | Skip TLS certificate verification (dev only) | false |
| `--tls-ca` | Path to custom CA certificate for TLS verification | None |
| `--local-ca` | PEM trust roots for HTTPS/WSS upstreams | System roots |
| `--protocol` / `-P` | Tunnel protocol: http, https, tcp, ws, wss, grpc (udp is rejected — the server has no UDP dataplane yet) | `http` |
| `--hostname` | Custom hostname for routing | None |
| `--visitor-env` | Environment variable name for the visitor secret | Disabled |
| `--json` | Emit JSON readiness events | false |
| `--path-prefix` | Path-based routing prefix | None |
| `--config` | Path to YAML tunnel config file (multi-tunnel mode) | None |
| `--ctrl-port` | Local control API port for `wormhole tunnels list` | 0 (disabled) |

For a TLS-only local service, run `wormhole client --local 8443 --local-host localhost --protocol https --local-ca dev-ca.pem`. Both `https` and `wss` verify the certificate against the local host and support WebSocket upgrades. Use `http` or `ws` for plaintext. The relay connection uses separate `--tls` flags. Even `--tls-insecure` leaves local verification enabled. The server controls the public URL.

Upgrade clients first. With a v0.8.1 client, the new server rejects HTTPS registration, WebSocket upgrades, and bodies over 256 KiB or of unknown length. These clients can silently truncate uploads and downloads. A 502 on a response can occur after the service has processed the request. Check the result before retrying a write. Inspector replay requires a complete request body and the original local target.

### Visitor access and local JSON commands

For an HTTP or WebSocket tunnel, set `HOOK_VISITOR` in the client environment to a separate random secret (for example, 32 random bytes encoded as hex). Use 32–256 printable ASCII characters without spaces. Pass only the environment variable name to the CLI. Stop the unprotected `demo` client first. Reuse the loopback server and Python backend above. Run this client in the foreground.

```sh
wormhole client --server 127.0.0.1:17000 --local 9000 --subdomain hook \
  --visitor-env HOOK_VISITOR --ctrl-port 7010 --inspector 4040 --json
```

Send the value in `X-Wormhole-Visitor` on every HTTP request or WS upgrade. The relay checks it before forwarding and removes the header. Missing, invalid or duplicate credentials return 401. Application `Authorization` and publisher `--token` / `--require-auth` are independent. The native browser WebSocket API cannot set this custom header. Use a client that can. Never put this secret in a URL.

Read the newline-delimited `ready` event on stdout after each connection. It includes `tunnels` and the enabled `control` and `inspector` URLs. Logs go to stderr. Use the record ID from the list as `ID` in another shell. Replay sends the request again, which can repeat side effects. Incomplete requests and failed exchanges are rejected. Redacted headers are omitted. Deleting the tunnel leaves the process running until interrupted.

In another trusted shell with the same exported secret, request a test file before listing records. Use `replay` only when safe.

```sh
printf 'X-Wormhole-Visitor: %s\n' "$HOOK_VISITOR" | curl --noproxy '*' -H @- -H 'Host: hook.localhost' http://127.0.0.1:8081/
wormhole tunnels list --json
wormhole inspect list --port 4040 --json
wormhole inspect get "$ID" --port 4040 --json
wormhole inspect replay "$ID" --port 4040 --json
wormhole tunnels delete default --json
```

Control and Inspector are local, unauthenticated APIs. Keep them on a trusted machine and never expose them through a tunnel. JSON and visitor modes use relay forwarding and IPv4 loopback management. `tunnels create --json` creates an **unprotected** temporary tunnel. For protection use the startup flag or the separate YAML map below. For YAML, pre-load both secrets into the client process environment. Select another environment variable and send SIGHUP to rotate the credential for new requests. Existing upgraded connections stay open.

```yaml
server: 127.0.0.1:17000
p2p: false
protected_tunnels:
  hook:
    local_port: 9000
    subdomain: hook
    visitor_env: HOOK_VISITOR
```

Use an updated single-node server and client. Outside numeric loopback listeners, both relay listeners require TLS. Use verified `--tls` for publishing and HTTPS/WSS for visits. Older servers cannot register protected tunnels. Older clients cannot publish entries in this separate map. Ordinary `tunnels` entries remain public, so remove any duplicate public route before migrating.

### `wormhole connect` Options

`wormhole connect <target-subdomain>` reaches another `wormhole client`'s exposed service directly over P2P, entirely bypassing the server relay. It doesn't register a tunnel of its own — it just opens a local listener and forwards accepted connections straight to the peer over the hole-punched UDP channel. Since there is no relay fallback in this mode, a failed hole punch (e.g. incompatible NAT types) fails the command outright.

| Flag | Description | Default |
|------|-------------|---------|
| `--server` / `-s` | Server address to connect to | `localhost:7000` |
| `--local` / `-l` | Local port to listen on (required) | — |
| `--local-host` | Local host to bind the listener to | `127.0.0.1` |
| `--token` / `-t` | Authentication token | None |
| `--tls` | Enable TLS for the server control connection | false |
| `--tls-insecure` | Skip TLS certificate verification (dev only) | false |
| `--tls-ca` | Path to custom CA certificate for TLS verification | None |

### Server Options

| Flag | Description | Default |
|------|-------------|---------|
| `--config` / `-c` | Path to a YAML server config file; explicitly-set fields override the flag defaults below (see [example](#server-config-file)) | None |
| `--port` | Tunnel listen port | `7000` |
| `--host` | Host to bind to | `0.0.0.0` |
| `--http-port` | HTTP traffic port | `80` |
| `--admin-port` | Admin API port | `7001` |
| `--admin-host` | Host for admin API (security: loopback only by default) | `127.0.0.1` |
| `--domain` | Domain for tunnel URLs (env: `WORMHOLE_DOMAIN`) | `localhost` |
| `--max-clients` | Max concurrent connected clients; beyond this, new connections are rejected before authentication (0 = unlimited) | `1000` |
| `--max-tunnels-per-client` | Max tunnels a single client may register (0 = unlimited) | `0` |
| `--max-concurrent-streams` | Max concurrent data-plane streams across all clients; saturating rejects new streams instead of queuing (0 = unlimited) | `10000` |
| `--max-streams-per-client` | Max concurrent data-plane streams for a single client, independent of the global limit above (0 = unlimited) | `500` |
| `--max-control-streams-per-client` | Max concurrent control-plane streams (register/ping/stats/close/P2P-offer) for a single client's own connection; protects the control plane itself from goroutine exhaustion (0 = unlimited) | `128` |
| `--shutdown-timeout` | How long to wait for in-flight HTTP/admin requests to finish during graceful shutdown before forcing them closed | `15s` |
| `--min-client-version` | Reject clients reporting an older semantic version, e.g. `0.6.0`; clients with a non-semver version (e.g. dev builds) are never rejected | (disabled) |
| `--reserved-subdomains` | Subdomains only `admin`-role tokens may claim (requires `--require-auth`); pass an empty string to disable | `admin,api,www,status,metrics,health` |
| `--tls` | HTTP TLS. Explicit flags (including false) override `WORMHOLE_TLS`, then `WORMHOLE_TLS_ENABLED`. Invalid booleans prevent startup | false |
| `--tls-email` | ACME registration email, defaults to `WORMHOLE_TLS_EMAIL` | None |
| `--tunnel-tls` | Enable TLS for tunnel control listener (defaults to `--tls`, and also defaults to `true` when `--require-auth` is set with a real `--domain` — see [Security](#security)) | see description |
| `--cert` | Path to TLS certificate file | None |
| `--key` | Path to TLS private key file | None |
| `--require-auth` | Require authentication for connections | false |
| `--auth-tokens` | Comma-separated pre-shared tokens | None |
| `--auth-secret` | HMAC secret for signed tokens (min 16 chars) | None |
| `--admin-token` | Token to protect admin API | None |
| `--persistence` | Storage backend: memory (default), sqlite, or redis | memory |
| `--persistence-path` | Path to SQLite database | `~/.wormhole/wormhole.db` |
| `--audit` | Enable structured audit logging | false |
| `--audit-persistence` | Audit storage backend: memory or sqlite | memory |
| `--audit-path` | Path to SQLite audit database | `~/.wormhole/audit.db` |
| `--audit-buffer-size` | In-memory audit ring buffer size (events) | 10000 |
| `--audit-retention-days` | Delete audit events older than this many days (0 = keep forever) | 90 |
| `--oidc-issuer` | OIDC issuer URL for JWT validation | None |
| `--oidc-client-id` | OAuth2 client ID for OIDC audience validation | None |
| `--oidc-team-claim` | JWT claim to use as team name | `email` |
| `--oidc-role-claim` | JWT claim to use as Wormhole role | None |
| `--oidc-allow-admin-role` | Allow OIDC role claims to grant Wormhole `admin`; when false, `admin` claims downgrade to the default member role | false |
| `--cluster-backend` | Cluster state backend: memory or redis | (disabled) |
| `--cluster-node-id` | Unique ID for this node in the cluster | `os.Hostname()` |
| `--cluster-node-addr` | Address other nodes use to reach this node | None |
| `--cluster-redis-addr` | Redis address for cluster state | None |
| `--cluster-redis-password` | Redis AUTH password | None |
| `--cluster-redis-db` | Redis database number | 0 |
| `--cluster-secret` | Shared secret validated on inter-node proxy requests (`X-Wormhole-Cluster-Secret`); required with `--cluster-backend redis` | None |
| `--auth-redis-addr` | Redis address for auth/team/revocation state (`--persistence redis`); falls back to `--cluster-redis-addr` | None |
| `--auth-redis-password` | Redis AUTH password for the auth store; falls back to `--cluster-redis-password` | None |
| `--auth-redis-db` | Redis database number for the auth store; falls back to `--cluster-redis-db` | 0 |

## API

### Admin API (Server)

```bash
# Health check (always public)
curl http://localhost:7001/health

# Statistics (requires --admin-token if configured)
curl -H "Authorization: Bearer <admin-token>" http://localhost:7001/stats

# Connected clients
curl -H "Authorization: Bearer <admin-token>" http://localhost:7001/clients

# Query audit log (JSON, filterable by type/from/to/limit)
curl -H "Authorization: Bearer <admin-token>" \
  "http://localhost:7001/audit?type=auth_failure&limit=50"

# Export audit log as CSV
curl -H "Authorization: Bearer <admin-token>" \
  "http://localhost:7001/audit/export?format=csv" -o audit.csv
```

### Client Control API

When `--ctrl-port` is set, a local HTTP control server exposes tunnel state:

```bash
# Start client with control API on port 7100
wormhole client --local 8080 --ctrl-port 7100

# Or with a config file
wormhole client --config ~/.wormhole/tunnels.yaml --ctrl-port 7100

# List active tunnels
wormhole tunnels list --ctrl-port 7100
# or directly:
curl http://localhost:7100/tunnels

# Dynamically add a tunnel to the running client (no restart needed)
wormhole tunnels create db --local 5432 --protocol tcp --ctrl-port 7100
# or directly:
curl -X POST http://localhost:7100/tunnels \
  -d '{"name":"db","local_port":5432,"protocol":"tcp"}'

# Remove a tunnel from the running client
wormhole tunnels delete db --ctrl-port 7100
# or directly:
curl -X DELETE http://localhost:7100/tunnels/db
```

### Authentication

For HMAC examples, supply a stable, random `WORMHOLE_AUTH_SECRET` and a separate `WORMHOLE_ADMIN_TOKEN` securely in the server environment. Use verified TLS outside loopback.

Wormhole supports three authentication modes:

```bash
# Simple pre-shared tokens
wormhole server --host 127.0.0.1 --http-port 8081 --require-auth --auth-tokens token1,token2
wormhole client --server 127.0.0.1:7000 --local 8080 --token token1 --p2p=false

# HMAC-SHA256 signed tokens (for team management)
wormhole server --require-auth

# OIDC (e.g. Google, Okta, Auth0)
wormhole server --require-auth \
  --oidc-issuer https://accounts.google.com \
  --oidc-client-id <your-client-id>

# OIDC role claims map to member/viewer by default. To allow an IdP claim
# to grant Wormhole admin (separate from --admin-token), opt in explicitly:
wormhole server --require-auth \
  --oidc-issuer https://accounts.google.com \
  --oidc-client-id <your-client-id> \
  --oidc-role-claim wormhole_role \
  --oidc-allow-admin-role

# Protect admin API with a separate token
wormhole server --admin-token my-admin-secret
```

### Login (OIDC Device Code Flow)

```bash
# Log in via your identity provider — browser URL is printed, token saved locally
wormhole login \
  --issuer https://accounts.google.com \
  --client-id <client-id> \
  --server tunnel.example.com:7000

# Subsequent client commands automatically use the saved token
wormhole client --server tunnel.example.com:7000 --tls --local 8080
```

### Multi-Tunnel Config File

Create `~/.wormhole/tunnels.yaml`:

Supply the publisher token through `WORMHOLE_TOKEN` if required. These named tunnels have no visitor check.

```yaml
server: tunnel.example.com:7000
tls: true

tunnels:
  web:
    local_port: 3000
    protocol: http
  api:
    local_port: 8080
    protocol: http
    subdomain: myapi
  db:
    local_port: 5432
    protocol: tcp
```

```bash
# Start all tunnels from config
wormhole client --config ~/.wormhole/tunnels.yaml --ctrl-port 7100

# Hot-reload tunnels without restart (add/remove tunnels in YAML, then:)
kill -HUP <wormhole-pid>

# List running tunnels
wormhole tunnels list --ctrl-port 7100
```

### Persistent Storage

For HMAC examples, supply a stable, random `WORMHOLE_AUTH_SECRET` and a separate `WORMHOLE_ADMIN_TOKEN` securely in the server environment. Use verified TLS outside loopback.

By default, Wormhole uses in-memory storage, which is lost on restart. To persist team data and token revocations, enable SQLite storage:

```bash
# Enable SQLite persistence (default path: ~/.wormhole/wormhole.db)
wormhole server --require-auth --persistence sqlite

# Specify custom database path
wormhole server --require-auth \
  --persistence sqlite \
  --persistence-path /var/lib/wormhole/data.db

# Redis-backed persistence: shares team/revocation state across HA nodes
# (see "Redis routing across nodes" below); falls back to
# --cluster-redis-addr if --auth-redis-addr isn't set
wormhole server --require-auth \
  --persistence redis \
  --auth-redis-addr redis.internal:6379
```

Persistent storage saves:
- Team information
- Revoked token blacklist (Redis: revocations auto-expire via TTL instead of needing a cleanup sweep)

### Audit Logging

```bash
# Enable in-memory audit log (ring buffer, 10 000 events)
wormhole server --audit

# Enable SQLite-backed audit log
wormhole server --audit --audit-persistence sqlite --audit-path /var/log/wormhole/audit.db

# Query recent auth failures
curl -H "Authorization: Bearer <token>" \
  "http://localhost:7001/audit?type=auth_failure&limit=20"

# Export full audit log as CSV
curl -H "Authorization: Bearer <token>" \
  "http://localhost:7001/audit/export?format=csv" -o audit.csv
```

### Redis routing across nodes

Use the same nonempty random `CLUSTER_SECRET` on both nodes. Set each node address to its internal HTTP listener. These examples require an isolated network and do not support visitor protection.

```bash
# Node 1
wormhole server \
  --cluster-backend redis \
  --cluster-redis-addr redis.internal:6379 \
  --cluster-secret "$CLUSTER_SECRET" \
  --persistence redis \
  --domain tunnel.example.com \
  --cluster-node-addr 10.0.0.1:80

# Node 2 (same Redis + cluster secret, node ID defaults to os.Hostname())
wormhole server \
  --cluster-backend redis \
  --cluster-redis-addr redis.internal:6379 \
  --cluster-secret "$CLUSTER_SECRET" \
  --persistence redis \
  --domain tunnel.example.com \
  --cluster-node-addr 10.0.0.2:80
```

Each node:
- Defaults `--cluster-node-id` to its hostname when unset, so nodes don't accidentally collide on the empty string
- Sends a heartbeat to Redis every 30 seconds, and in the same cycle re-registers (TTL-refreshes) every route it currently owns — subdomain, hostname, and path-prefix routes alike — so long-lived tunnels never silently expire out of the shared state store
- Looks up unknown subdomains/hostnames/paths in Redis and proxies HTTP requests to the owning node via `httputil.ReverseProxy`, attaching `--cluster-secret` as a header so peer nodes reject forged proxy traffic; Redis-backed clusters fail startup if this shared secret is missing
- With `--persistence redis`, revoking a token or updating a team on one node is instantly visible to every other node (no propagation delay); falls back to `--cluster-redis-addr`/`--cluster-redis-password`/`--cluster-redis-db` if `--auth-redis-*` isn't set separately
- Reports Redis connectivity in `GET /health` (`cluster.state_store_healthy`); status flips to `"degraded"` if the state store becomes unreachable
- On reconnect, reclaims a subdomain/hostname/path immediately if the previous owner's session has gone stale (mux closed), instead of returning a spurious conflict
- Cleans up its routes from Redis on client disconnect
- **TCP tunnels remain node-local**: a TCP tunnel is only reachable through the node the client is connected to (no cross-node TCP proxying, unlike HTTP/WS) — put node addresses/ports behind a TCP-aware load balancer (e.g. HAProxy `mode tcp`) if you need TCP HA

### Inspector API (Client)

```bash
# List captured records
curl http://localhost:4040/api/inspector/records

# Get record details
curl http://localhost:4040/api/inspector/records/:id

# Get inspector stats
curl http://localhost:4040/api/inspector/stats

# Clear all records
curl -X POST http://localhost:4040/api/inspector/clear

# Toggle capture on/off
curl -X POST http://localhost:4040/api/inspector/toggle

# Real-time stream (WebSocket)
wscat -c ws://localhost:4040/api/inspector/ws
```

## Development

### Building from Source

```bash
# Clone repository
git clone https://github.com/lucientong/wormhole.git
cd wormhole

# Build
make build

# Run tests
make test

# Run with coverage
make test-coverage

# Lint (requires golangci-lint)
golangci-lint run ./...
```

### Project Structure

```
wormhole/
├── cmd/
│   ├── wormhole/         # CLI entry point (Cobra)
│   │   └── cmd/
│   │       ├── client.go   # wormhole client
│   │       ├── server.go   # wormhole server
│   │       ├── connect.go  # wormhole connect (client-to-client P2P, no relay)
│   │       ├── tunnels.go  # wormhole tunnels list/create/delete
│   │       ├── inspect.go  # wormhole inspect list/get/replay
│   │       └── login.go    # wormhole login (OIDC Device Flow)
│   ├── server/           # Standalone server entry (thin wrapper)
│   └── client/           # Standalone client entry (thin wrapper)
├── pkg/
│   ├── client/           # Client core (config, multi-tunnel, hot-reload, control API)
│   ├── server/           # Server core (config, routing, handler, TLS, admin, cluster)
│   │   ├── state.go        # StateStore interface
│   │   ├── state_memory.go # In-memory StateStore (single-node)
│   │   ├── state_redis.go  # Redis StateStore (multi-node)
│   │   └── tunnel_registry.go # Routes and cluster heartbeat
│   ├── tunnel/           # Core tunneling (mux, frame, stream)
│   ├── inspector/        # Traffic inspection (capture, storage, websocket)
│   ├── p2p/              # P2P direct connection (STUN, hole punch, predictor, UDPMux, UDPStream)
│   ├── proto/            # Control protocol (Protobuf + JSON fallback)
│   ├── auth/             # Authentication & RBAC
│   │   ├── token.go        # HMAC tokens, OIDC integration
│   │   ├── oidc.go         # OIDC Discovery + JWKS JWT validation
│   │   ├── oauth.go        # OAuth2 Device Code Flow
│   │   ├── credentials.go  # Token persistence (~/.wormhole/credentials.json)
│   │   ├── audit.go        # AuditLogger + event convenience methods
│   │   └── audit_store.go  # AuditStore interface (memory + SQLite backends)
│   ├── version/          # Build version info
│   └── web/              # Embedded web UI
├── web/                  # Frontend source (SolidJS)
├── docs/                 # Architecture documentation
├── deployments/          # Docker, systemd configs
└── scripts/              # Build and install scripts
```

## Security

Wormhole is designed with security in mind, but as a tunneling tool that exposes local services to the internet, proper configuration is essential.

### Security Features

| Feature | Description |
|---------|-------------|
| **TLS Encryption** | HTTP listener and tunnel control channel encrypted via TLS 1.2+ with Let's Encrypt auto-certificates or manual certificates; client supports `--tls` / `--tls-insecure` / `--tls-ca` |
| **P2P E2E Encryption** | X25519 ECDH key exchange + AES-256-GCM for direct P2P connections |
| **HMAC-SHA256 Tokens** | Signed team tokens with expiration and revocation support |
| **OIDC** | OIDC Discovery + JWKS JWT validation; claims-based team/role mapping; no password ever stored |
| **RBAC** | Role-based access control (admin / member / viewer); write operations (register/close a tunnel) require `PermissionWrite` — `viewer` tokens are rejected server-side, not just hidden in the UI |
| **Rate Limiting** | Automatic IP blocking after repeated authentication failures |
| **Token Revocation** | Individual token blacklist + team-level bulk revocation (version-based) with persistent storage |
| **Constant-time Auth** | Admin token comparison uses `crypto/subtle` to prevent timing attacks |
| **Request Limits** | MaxHeaderBytes and request body size limits to mitigate DoS |
| **Audit Logging** | Structured event log (auth, tunnel, P2P) with SQLite persistence, Admin API export, and a configurable retention sweep (`--audit-retention-days`, default 90) |
| **Metrics Protection** | `/metrics` requires the same admin authentication as the rest of the Admin API — it is never exposed unauthenticated |
| **Atomic Subdomain Reservation** | Subdomain claims are reserved atomically (local map / Redis `SETNX`); a genuine conflict with a live owner rejects the connecting client instead of silently overwriting the existing route |

### Deployment checklist

For HMAC examples, supply a stable, random `WORMHOLE_AUTH_SECRET` and a separate `WORMHOLE_ADMIN_TOKEN` securely in the server environment. Use verified TLS outside loopback.

> ⚠️ **Do not use default settings in production.** Follow this checklist to harden your deployment.

```bash
wormhole server \
  --domain tunnel.example.com \
  --http-port 443 --tls \
  --require-auth \
  --persistence sqlite \
  --persistence-path /var/lib/wormhole/wormhole.db \
  --audit \
  --audit-persistence sqlite
```

- [ ] **Enable TLS** (`--tls`): Without TLS, all traffic (including auth tokens) is transmitted in plaintext. Always enable TLS in production.
- [ ] **Enable Authentication** (`--require-auth`): Without auth, anyone can create tunnels on your server.
- [ ] **Set a strong auth secret** (`--auth-secret`): Use at least 32 random characters. This secret signs all team tokens.
- [ ] **Protect the Admin API** (`--admin-token`): Without a token, other processes on the host can access the API.
- [ ] **Use persistent storage** (`--persistence sqlite`): Ensures token revocations survive server restarts.
- [ ] **Enable audit logging** (`--audit --audit-persistence sqlite`): Maintains a persistent record of authentication events and tunnel lifecycle.

Keep the admin API on `127.0.0.1`.

### Security Considerations

#### Tunnel Control-Channel TLS

`--tunnel-tls` defaults on with `--tls` or with both `--require-auth` and a real domain. If either enabled listener fails TLS setup the server exits, even without authentication. With TLS disabled, credentials can travel in plaintext. For AutoTLS, reserve port 80 for HTTP-01 and use a separate HTTPS port.

#### P2P Mode

P2P direct connections feature **end-to-end encryption** using X25519 ECDH key exchange and AES-256-GCM authenticated encryption. The key exchange happens via the server's signaling channel, but the server never sees the shared secret — only public keys are relayed. This provides:

- **X25519 ECDH** key agreement for perfect forward secrecy per session
- **AES-256-GCM** authenticated encryption for all data packets
- **HMAC-SHA256** authentication of hole-punch probes to prevent injection
- **HKDF-SHA256** key derivation with separate keys for encryption and probe authentication

**Two P2P scenarios, two different traffic paths.** Public visitors hitting your tunnel's hostname (a plain browser, curl, etc.) can never be hole-punched — the server physically cannot NAT-traverse with an arbitrary HTTP client — so that traffic always goes through the encrypted relay. What P2P actually accelerates is **`wormhole connect`**: when the peer on the other end is *also* a `wormhole client`, both sides hole-punch and all data flows directly over the encrypted UDP channel end-to-end, with the server used purely for signaling (it never sees a single byte of tunneled traffic). If the hole punch fails or the P2P channel later dies, `wormhole connect` closes its local listener rather than silently degrading to relay — there is no relay path for a connect-mode session (the server never registered a tunnel for it), so a lost P2P path really does mean the connection is gone until you retry.

The reliable UDP transport (`UDPMux` + `UDPStream`) underneath both `wormhole connect` and the P2P-accelerated data plane uses RFC 6298-style adaptive retransmission (SRTT/RTTVAR/RTO estimation with per-segment exponential backoff) instead of a fixed timeout, so throughput degrades gracefully under real-world jitter and packet loss instead of retransmitting either too eagerly or too slowly.

For Symmetric+Symmetric NAT pairs, the signaling server predicts a small set of likely peer ports and both clients include those candidate endpoints in the same UDP hole-punch loop as the primary public endpoint. This improves the odds of a direct path without changing the fallback behavior: if no probe response arrives before the timeout, `wormhole connect` still reports the failed direct connection.

```bash
# Disable P2P to force all traffic through the encrypted relay
wormhole client --local 8080 --p2p=false

# Direct client-to-client connection, no relay fallback by design
wormhole connect <peer-subdomain> --local 9090
```

**Diagnosing NAT compatibility**: `wormhole nat-check` runs STUN discovery standalone (no Wormhole server needed) and prints your NAT type, whether it's traversable, and a quick reference table of typical environments (home broadband, carrier-grade NAT, corporate networks, cloud VPS, ...). Run it before troubleshooting a `wormhole connect` session that keeps falling back to relay — if either peer reports `Symmetric`, that's the answer:

```bash
wormhole nat-check
wormhole nat-check --timeout 15   # slower network, give STUN more time
```

#### Inspector

The traffic inspector captures and displays HTTP request/response data. In production:

- **Do not enable the inspector** on public-facing deployments
- Keep Inspector on `127.0.0.1`. URLs and bodies may contain secrets even after header redaction.
- CORS is restricted to localhost origins by default
- Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, etc.) are redacted in captured requests/responses regardless of these settings, and the default per-record body capture limit is 256KB

#### Admin API Without Token

If `--admin-token` is not configured, the Admin API **only allows requests from loopback addresses** (`127.0.0.1` / `::1`). Non-loopback requests are rejected with a 403 error. This means:
- Local access (e.g. `curl http://localhost:7001/stats`) works without a token
- Remote access requires `--admin-token` to be configured


Keep the admin API on `127.0.0.1`.

Always configure `--admin-token` in production.

#### Subdomain Randomness

Auto-generated subdomains use 64-bit cryptographic randomness (`crypto/rand`), producing 16-character hex strings. This makes brute-force subdomain guessing infeasible.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow, testing guidelines, and how to submit a pull request.

## License

Apache License — see [LICENSE](LICENSE) for details.
