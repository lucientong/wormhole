# 🕳️ Wormhole

**面向本地服务的 HTTP 隧道和请求检查工具。**

用于本地开发和 Webhook 调试。客户端默认连接 `localhost:7000`。外部访问需要自行配置可达的中继和路由。

[![CI](https://github.com/lucientong/wormhole/actions/workflows/ci.yml/badge.svg)](https://github.com/lucientong/wormhole/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/lucientong/wormhole)](https://goreportcard.com/report/github.com/lucientong/wormhole)
[![Go Reference](https://pkg.go.dev/badge/github.com/lucientong/wormhole.svg)](https://pkg.go.dev/github.com/lucientong/wormhole)
[![codecov](https://codecov.io/gh/lucientong/wormhole/branch/master/graph/badge.svg)](https://codecov.io/gh/lucientong/wormhole)
[![Release](https://img.shields.io/github/v/release/lucientong/wormhole)](https://github.com/lucientong/wormhole/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/lucientong/wormhole)](go.mod)
[![License](https://img.shields.io/github/license/lucientong/wormhole)](LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/lucientong/wormhole)](https://hub.docker.com/r/lucientong/wormhole)
[![GitHub Downloads](https://img.shields.io/github/downloads/lucientong/wormhole/total)](https://github.com/lucientong/wormhole/releases)

**[English](README.md)**

## 功能特性

- **访客保护** — 可为 HTTP 和 WebSocket 隧道分别设置访客凭据
- 🔒 **安全** — TLS 加密，支持 Let's Encrypt 自动证书
- 🌐 **HTTP/HTTPS** — 完整 HTTP 支持，基于 Host 的路由
- 🔌 **TCP 隧道** — 支持任意 TCP 协议（gRPC、WebSocket 等）
- 📊 **流量检查** — 内置流量检查 UI，WebSocket 实时推送
- 🤝 **P2P 直连** — NAT 穿透与点对点直连，端到端加密（X25519 + AES-256-GCM），IPv4/IPv6 双栈；`wormhole connect` 让两个客户端全程走 P2P 交换真实流量，完全绕开服务端中转
- 🔑 **认证与权限** — HMAC-SHA256 团队 Token + 角色权限控制（Admin/Member/Viewer）
- 📋 **审计日志** — 结构化审计事件日志，支持 SQLite 持久化及 CSV/JSON 导出 API
- 📁 **声明式配置** — YAML 配置文件、多隧道、SIGHUP 热重载、`wormhole tunnels list`
- 🐳 **Docker 就绪** — 支持 Docker 和 systemd 部署

## 快速开始

### 安装

**升级 v0.8.2 时先升级客户端，再升级中继。** 启用访客保护或重试失败请求前请阅读[升级说明](CHANGELOG_zh.md#v082)。

从 [GitHub Releases](https://github.com/lucientong/wormhole/releases) 下载对应平台的归档和 `checksums.txt`。解压前比对 SHA-256。以下以 v0.8.2 发布后的 Linux amd64 为例。

```sh
file=wormhole_0.8.2_linux_x86_64.tar.gz
awk -v f="$file" '$2 == f { print $1 "  " f }' checksums.txt | sha256sum -c - &&
  tar -xzf "$file" && ./wormhole version
```

Linux、macOS 提供 x86_64 和 arm64 归档，Windows 提供 x86_64 ZIP。使用 DEB/RPM 前请看 [systemd 路径说明](#systemd)。Homebrew 安装当前 tap 版本（`brew install lucientong/tap/wormhole`）。Docker 镜像 `lucientong/wormhole:0.8.2` 在发布作业成功后单独推送。

正式归档和 Linux 软件包内嵌发布版本号。Docker 构建目前使用程序的默认版本号（`dev`），请核对镜像标签和摘要。直接执行 `go install` 也不会注入发布时的链接参数。

从版本源码构建完整 Inspector 界面需要 Go 1.26.12、Node.js 20 和 Make。`go install github.com/lucientong/wormhole/cmd/wormhole@v0.8.2` 使用内置简版界面。

```sh
git clone --branch v0.8.2 https://github.com/lucientong/wormhole.git
cd wormhole && make build
./dist/wormhole version
```

### 三步本地闭环体验

分别在三个终端运行。请在仅含测试文件的目录启动 Python 服务。此示例允许本机访客免密访问。

```sh
wormhole server --host 127.0.0.1 --port 17000 --http-port 8081
python3 -m http.server 9000 --bind 127.0.0.1
wormhole client --server 127.0.0.1:17000 --local 9000 --subdomain demo --p2p=false
```

访问时请带上实际 HTTP 端口，即使输出的 URL 未包含该端口。

```sh
curl --noproxy '*' -H 'Host: demo.localhost' http://127.0.0.1:8081/
```

### 使用

```bash
# 暴露本地 8080 端口
wormhole 8080

# 显式指定客户端命令
wormhole client --local 8080

# 连接到指定服务器
wormhole client --server tunnel.example.com:7000 --tls --local 8080

# 请求指定子域名
wormhole client --local 8080 --subdomain myapp

# 启用流量检查器
wormhole client --local 8080 --inspector 4040

# 禁用 P2P 模式（仅使用中继）
wormhole client --local 8080 --p2p=false

# 在依赖 P2P 之前先诊断你的 NAT 类型（不需要连 server）
wormhole nat-check

# client 间直连（完全绕过中继）：peer A 正常暴露服务，peer B 通过对方的
# 子域名直接打洞连过去，全程走加密 UDP 通道——server 只做信令，不转发流量
wormhole client --local 8080 --subdomain peer-a   # 在 peer A 上执行
wormhole connect peer-a --local 9090               # 在 peer B 上执行
```

示例需要运行中的中继，远程连接应启用并验证 TLS。

## 架构

> 📖 详细的协议设计和系统架构，请参阅 [架构指南](docs/architecture_zh.md)。

```
┌─────────────────┐         ┌─────────────────┐         ┌─────────────────┐
│   外部用户       │   HTTP  │  Wormhole       │   隧道  │  你的本地        │
│   (互联网)       │ ──────► │  Server (VPS)   │ ──────► │  服务 :8080     │
└─────────────────┘         └─────────────────┘         └─────────────────┘
                                    │
                            ┌───────┴───────┐
                            │ TLS + 路由    │
                            │ + 端口分配    │
                            └───────────────┘
```

### 核心设计

- **多路复用隧道**：单个 TCP 连接承载多个逻辑 Stream（控制、HTTP 请求、心跳），使用自定义二进制帧协议
- **基于 Host 的路由**：Server 根据 `Host` 头和子域名将 HTTP 请求路由到对应的 Client
- **流量检查器**：客户端 HTTP 流量捕获，带实时 Web UI（WebSocket 推送 + REST API）
- **P2P 直连**：基于 STUN 的 NAT 发现（IPv4/IPv6 双栈）+ UDP 打洞实现直连，自动降级到中继模式
- **认证授权**：HMAC-SHA256 签名 Token + 角色权限控制（admin/member/viewer），支持预共享 Token 快速接入
- **OIDC**：OIDC Discovery + JWKS JWT 校验；OAuth2 设备码流程支持命令行登录；凭证持久化到 `~/.wormhole/credentials.json`
- **审计日志**：结构化事件（认证、隧道、P2P）存储在内存（环形缓冲）或 SQLite；通过 Admin API 查询，支持 CSV/JSON 导出
- **多隧道配置**：YAML 配置文件定义多个隧道（客户端和服务端均支持，通过 `--config`/`-c`）；SIGHUP 触发差量热重载；本地控制 API（`--ctrl-port`）支持 `wormhole tunnels list/create/delete`——无需重启即可给运行中的 client 增删隧道
- **Redis 路由**：可插拔的 `StateStore` 接口；内存（单节点）或 Redis 后端；集群心跳周期刷新每条路由的 TTL，子域名/hostname/path 路由均可跨节点索引；跨节点代理通过 `httputil.ReverseProxy` 转发，并附带 `--cluster-secret` 校验；TCP 隧道在 HA 下仅限节点本地（详见[架构文档](docs/architecture_zh.md#ha--多节点控制面)）
- **资源上限与版本协商**：`--max-concurrent-streams`/`--max-streams-per-client` 限制并发数据流数量（全局 + 单客户端），防止负载过高时资源被打爆；`--min-client-version` 拒绝低于指定语义化版本的 client；server 在鉴权阶段广播真实能力集（`p2p`/`multi-tunnel`/`cluster`/`audit` 等），client 据此决定是否尝试可选行为（例如是否发送 P2P offer），而不是盲目假设对端支持
- **热路径分配池化**：隧道多路复用器的数据发送路径，以及每一条双向代理循环（HTTP 响应体、WebSocket、TCP 隧道、`wormhole connect`）都复用池化的临时缓冲区，而不是每次写入/每条连接都重新分配，在压测中明显降低了单次操作的分配量（详见[架构文档](docs/architecture_zh.md#热路径性能)）
- **感知 ctx 取消的优雅关闭**：服务端根生命周期 context 在 `Shutdown()` 的第一步就被取消，因此阻塞在调用树深处（认证握手、TCP 端口分配、P2P 对端通知）的操作会立即响应，不再需要等自身的固定超时；`tunnel.Stream` 新增可取消的 `ReadContext`/`WriteContext`，服务端和客户端的每一个控制面 RPC（认证、注册、心跳、统计、关闭、P2P offer/result）都统一使用它们，纯 `Read`/`Write` 数据面热路径不会有任何额外开销（详见[架构文档](docs/architecture_zh.md#可靠性与协议保障)）

### 组件

- **wormhole-server**：运行在有公网 IP 的 VPS 上，处理路由和 TLS
- **wormhole-client**：在本地运行，连接服务器并转发流量

## 服务器部署

### Docker（推荐）

以下 Compose 示例会发布 7000 和 80，默认未开启认证。请先限制网络访问。用本地源码构建，管理端仅在容器内监听 `127.0.0.1:7001`。

```bash
VERSION=local docker compose -f deployments/docker/docker-compose.yml up --build -d
```

公网部署应启用认证和 TLS。以下替代方案使用本地构建的镜像，请先停止 Compose 服务释放 7000 端口。先通过安全渠道设置稳定的 `WORMHOLE_AUTH_SECRET`，在构建上下文之外准备证书和私钥。

```bash
docker run -d --cap-drop ALL --security-opt no-new-privileges:true \
  -p 7000:7000 -p 443:8080 -v wormhole-data:/data \
  -v /etc/wormhole/certs:/certs:ro -e WORMHOLE_AUTH_SECRET \
  lucientong/wormhole:local server --http-port 8080 --domain tunnel.example.com \
  --tls --cert /certs/fullchain.pem --key /certs/privkey.pem --require-auth \
  --persistence sqlite --persistence-path /data/wormhole.db \
  --audit --audit-persistence sqlite --audit-path /data/audit.db
```

非 root 用户 `wormhole` 需要能写 `/data`、读证书和私钥。旧卷和绑定挂载可能需要调整属主。Compose 把审计写入 `/data/audit.db`。只有 `--require-auth` 配合 HMAC 密钥才会使用 `/data/wormhole.db`。客户端也要启用 TLS。原生 ACME 的 HTTP-01 另需容器内监听 80，仅映射到 8080 无法满足，请使用手工证书。

### Systemd

**DEB/RPM** 安装到 `/usr/bin/wormhole`，随包单元却调用 `/usr/local/bin/wormhole`。首次启动前确认 `wormhole` 系统用户和组存在，将已安装单元的程序路径改为 `/usr/bin/wormhole`，保留全部服务参数。用 `systemctl cat wormhole-server` 核对，修改后执行 `sudo systemctl daemon-reload`，升级时复查路径。下方手动安装步骤假设已有解压的程序和源码目录。

先将单元文件里的示例域名和邮箱替换为自己的配置。HTTPS 使用 443，ACME 使用 80。状态目录为 `/var/lib/wormhole`。对外开放前请配置 `--require-auth` 和 HMAC 密钥。

```bash
# 安装二进制文件
sudo cp wormhole /usr/local/bin/

# 创建用户
sudo useradd -r -U -s /bin/false wormhole

# 安装 service 文件
sudo cp deployments/systemd/wormhole-server.service /etc/systemd/system/

# 启动服务
sudo systemctl daemon-reload
sudo systemctl enable wormhole-server
sudo systemctl start wormhole-server
```

### 手动运行

先在服务端环境设置私有随机 `WORMHOLE_AUTH_SECRET`，为 AutoTLS 预留 80 端口。

```bash
wormhole server \
  --port 7000 \
  --domain tunnel.example.com \
  --http-port 443 --tls --require-auth
```

### 服务器配置文件

除了长长的命令行参数，服务器也可以从 YAML 文件加载配置（`--config` / `-c`），风格与客户端的 `--config` 文件一致：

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

使用 `--config` 时服务端读取配置文件和默认值，忽略其他服务参数及其环境变量回退值。用私有随机值替换示例密钥，限制文件仅服务用户可读，并为 AutoTLS 预留 80 端口。

## 配置

### 客户端选项

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--server` | 服务器地址 | `localhost:7000` |
| `--local` | 要暴露的本地端口 | 必填 |
| `--local-host` | 转发目标主机 | `127.0.0.1` |
| `--subdomain` | 请求指定子域名 | 自动生成 |
| `--token` | 团队认证 Token | 无 |
| `--inspector` | 检查器 UI 端口 | 0（禁用） |
| `--inspector-host` | 检查器 UI 绑定地址 | `127.0.0.1` |
| `--p2p` | 启用 P2P 直连 | true |
| `--tls` | 启用 TLS 连接 | false |
| `--tls-insecure` | 跳过 TLS 证书验证（仅开发环境） | false |
| `--tls-ca` | 自定义 CA 证书路径 | 无 |
| `--local-ca` | 本地 HTTPS/WSS 上游使用的 PEM 根证书 | 系统根证书 |
| `--protocol` / `-P` | 隧道协议：http、https、tcp、ws、wss、grpc（udp 会被拒绝——服务端尚未实现 UDP 数据面） | `http` |
| `--hostname` | 自定义域名路由 | 无 |
| `--visitor-env` | 访客密钥的环境变量名 | 禁用 |
| `--json` | 输出 JSON 就绪事件 | false |
| `--config` | 多隧道 YAML 路径 | 无 |
| `--ctrl-port` | 本机控制端口 | 0（禁用） |
| `--path-prefix` | 路径前缀路由 | 无 |

本地服务只接受 TLS 时，可运行 `wormhole client --local 8443 --local-host localhost --protocol https --local-ca dev-ca.pem`。`https` 与 `wss` 都会按本地主机名校验证书，并支持 WebSocket 升级。明文服务使用 `http` 或 `ws`。连接中继的 `--tls` 系列参数独立生效，即使指定 `--tls-insecure` 也不会关闭本地证书验证。公网 URL 由服务端决定。

请先升级客户端。v0.8.1 客户端可能静默截断上传和下载。新服务端会拒绝这类客户端的 HTTPS 注册、WebSocket 升级，以及长度未知或超过 256 KiB 的正文。若因响应过大收到 502，本地服务可能已经处理请求，重试写入前请核对结果。Inspector 仅允许向原本地目标回放正文完整的请求。

### 访客保护与本机 JSON 命令

先停止未受保护的 `demo` 客户端。沿用前文的回环中继和 Python 服务，前台启动以下客户端。在客户端环境中给 `HOOK_VISITOR` 设置独立随机密钥，例如将 32 个随机字节编码为十六进制。密钥应为 32–256 个不含空格的可打印 ASCII 字符。命令行只传环境变量名。

```sh
wormhole client --server 127.0.0.1:17000 --local 9000 --subdomain hook \
  --visitor-env HOOK_VISITOR --ctrl-port 7010 --inspector 4040 --json
```

每个 HTTP 请求或 WS 升级请求都用 `X-Wormhole-Visitor` 携带访客密钥。中继在转发前校验并移除此头，缺失、错误或重复均返回 401。应用的 `Authorization` 与发布端的 `--token`、`--require-auth` 分别独立。浏览器原生 WebSocket API 无法设置此头，请使用支持自定义请求头的客户端。切勿把密钥放入 URL。

每次连接成功后从标准输出读取一行 `ready` JSON，包含 `tunnels` 和已启用的 `control`、`inspector` 地址。日志写入标准错误。在另一终端中将列表里的记录 ID 赋给 `ID`。回放可能重复写入，本机只接受请求正文完整且传输未报错的记录，并跳过已脱敏的请求头。删除最后一条隧道后客户端仍运行，按 Ctrl+C 退出。

在另一个可信终端导出相同密钥，先请求测试文件，再查看记录。确认可以重复执行后再回放。

```sh
printf 'X-Wormhole-Visitor: %s\n' "$HOOK_VISITOR" | curl --noproxy '*' -H @- -H 'Host: hook.localhost' http://127.0.0.1:8081/
wormhole tunnels list --json
wormhole inspect list --port 4040 --json
wormhole inspect get "$ID" --port 4040 --json
wormhole inspect replay "$ID" --port 4040 --json
wormhole tunnels delete default --json
```

Control 与 Inspector 是免鉴权本机接口，只能在可信机器使用，勿通过隧道公开。JSON 和访客模式使用中继转发，管理接口只绑定 IPv4 回环。`tunnels create --json` 创建的是**不受保护**的临时隧道。需要保护时用启动参数，或使用以下独立 YAML 配置。YAML 轮换前，需在客户端进程启动时将两份密钥载入环境。更换环境变量名并发送 SIGHUP 可为新请求轮换凭据，已升级连接不受影响。

```yaml
server: 127.0.0.1:17000
p2p: false
protected_tunnels:
  hook:
    local_port: 9000
    subdomain: hook
    visitor_env: HOOK_VISITOR
```

请同时升级客户端与单节点服务端。除数字回环监听外，中继两端口均须开启 TLS。发布者使用校验证书的 `--tls`，访客使用 HTTPS/WSS。旧服务端无法注册受保护隧道，旧客户端不会发布独立配置段中的条目。普通 `tunnels` 条目仍公开，迁移前须移除重复的公开路由。

### `wormhole connect` 选项

`wormhole connect <对方子域名>` 直接通过 P2P 连接另一个 `wormhole client` 暴露的服务，完全绕过服务器中继。它不会像 `wormhole client` 那样注册自己的隧道，只是打开一个本地监听，把接受到的连接直接转发给对端（经过打洞后的加密 UDP 通道）。由于该模式没有中继兜底，一旦打洞失败（例如双方 NAT 类型不兼容），命令会直接失败退出。

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--server` / `-s` | 要连接的服务器地址 | `localhost:7000` |
| `--local` / `-l` | 本地监听端口（必填） | 无 |
| `--local-host` | 本地监听绑定地址 | `127.0.0.1` |
| `--token` / `-t` | 认证 Token | 无 |
| `--tls` | 对服务器控制连接启用 TLS | false |
| `--tls-insecure` | 跳过 TLS 证书验证（仅开发环境） | false |
| `--tls-ca` | 自定义 CA 证书路径 | 无 |

### 服务器选项

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--config` / `-c` | YAML 服务器配置文件路径；文件中明确设置的字段会覆盖下方的命令行默认值（见[示例](#服务器配置文件)） | 无 |
| `--port` | 隧道监听端口 | `7000` |
| `--host` | 绑定地址 | `0.0.0.0` |
| `--http-port` | HTTP 流量端口 | `80` |
| `--admin-port` | 管理 API 端口 | `7001` |
| `--admin-host` | 管理 API 绑定地址（安全：默认仅监听本地） | `127.0.0.1` |
| `--domain` | 隧道 URL 域名（环境变量：`WORMHOLE_DOMAIN`） | `localhost` |
| `--max-clients` | 最大并发连接客户端数；超出后新连接在鉴权之前即被拒绝（0 = 不限制） | `1000` |
| `--max-tunnels-per-client` | 单个客户端最多可注册的隧道数（0 = 不限制） | `0` |
| `--max-concurrent-streams` | 所有客户端合计的最大并发数据流数；超出上限会拒绝新流而非排队等待（0 = 不限制） | `10000` |
| `--max-streams-per-client` | 单个客户端的最大并发数据流数，独立于上面的全局上限（0 = 不限制） | `500` |
| `--max-control-streams-per-client` | 单个客户端自身连接上的最大并发控制面流数（register/ping/stats/close/P2P-offer），保护控制面自身不被耗尽 goroutine（0 = 不限制） | `128` |
| `--shutdown-timeout` | 优雅关闭时，等待进行中的 HTTP/管理请求完成的时长，超时后强制关闭 | `15s` |
| `--min-client-version` | 拒绝声明版本低于此值的 client，例如 `0.6.0`；版本号不是标准 semver 的 client（如 dev 构建）永远不会被拒绝 | （禁用） |
| `--reserved-subdomains` | 仅 `admin` 角色 token 可占用的子域名（需配合 `--require-auth`）；传空字符串可关闭该限制 | `admin,api,www,status,metrics,health` |
| `--tls` | HTTP TLS，优先级为显式参数（包括 false）、`WORMHOLE_TLS`、`WORMHOLE_TLS_ENABLED`。非法布尔值拒绝启动 | false |
| `--tls-email` | ACME 注册邮箱，未指定时读取 `WORMHOLE_TLS_EMAIL` | 无 |
| `--tunnel-tls` | 隧道控制链路 TLS（默认跟随 `--tls`；**当 `--require-auth` 且配置了真实 `--domain` 时也默认开启**，见 [安全](#安全)） | 见说明 |
| `--cert` | TLS 证书文件路径 | 无 |
| `--key` | TLS 私钥文件路径 | 无 |
| `--require-auth` | 要求客户端认证 | false |
| `--auth-tokens` | 预共享 Token 列表（逗号分隔） | 无 |
| `--auth-secret` | HMAC 签名密钥（至少 16 字符） | 无 |
| `--admin-token` | 管理 API 访问 Token | 无 |
| `--persistence` | 存储后端：memory（默认）、sqlite 或 redis | memory |
| `--persistence-path` | SQLite 数据库路径 | ~/.wormhole/wormhole.db |
| `--audit` | 启用结构化审计日志 | false |
| `--audit-persistence` | 审计存储后端：memory 或 sqlite | memory |
| `--audit-path` | SQLite 审计数据库路径 | ~/.wormhole/audit.db |
| `--audit-buffer-size` | 内存审计环形缓冲区大小（事件数） | 10000 |
| `--audit-retention-days` | 审计事件保留天数，超过则清理（0 = 永久保留） | 90 |
| `--oidc-issuer` | 用于 JWT 验证的 OIDC issuer URL | 无 |
| `--oidc-client-id` | 用于 OIDC audience 校验的 OAuth2 client ID | 无 |
| `--oidc-team-claim` | 用作团队名的 JWT claim | `email` |
| `--oidc-role-claim` | 用作 Wormhole 角色的 JWT claim | 无 |
| `--oidc-allow-admin-role` | 允许 OIDC 角色 claim 授予 Wormhole `admin`；关闭时 `admin` claim 会降级为默认 member 角色 | false |
| `--cluster-backend` | 集群状态后端：memory 或 redis | （禁用） |
| `--cluster-node-id` | 本节点在集群中的唯一 ID | `os.Hostname()` |
| `--cluster-node-addr` | 其他节点访问本节点的地址 | 无 |
| `--cluster-redis-addr` | 集群状态使用的 Redis 地址 | 无 |
| `--cluster-redis-password` | Redis AUTH 密码 | 无 |
| `--cluster-redis-db` | Redis 数据库编号 | 0 |
| `--cluster-secret` | 节点间代理请求校验用的共享密钥（`X-Wormhole-Cluster-Secret`）；使用 `--cluster-backend redis` 时必填 | 无 |
| `--auth-redis-addr` | 鉴权/团队/吊销状态使用的 Redis 地址（`--persistence redis`）；未设置时回退到 `--cluster-redis-addr` | 无 |
| `--auth-redis-password` | 鉴权存储的 Redis AUTH 密码；未设置时回退到 `--cluster-redis-password` | 无 |
| `--auth-redis-db` | 鉴权存储的 Redis 数据库编号；未设置时回退到 `--cluster-redis-db` | 0 |

## API

### 管理 API（服务器端）

```bash
# 健康检查（始终公开）
curl http://localhost:7001/health

# 统计信息（配置 --admin-token 后需携带 Token）
curl -H "Authorization: Bearer <admin-token>" http://localhost:7001/stats

# 已连接的客户端
curl -H "Authorization: Bearer <admin-token>" http://localhost:7001/clients

# 查询审计日志（JSON，支持按类型/起止时间/条数过滤）
curl -H "Authorization: Bearer <admin-token>" \
  "http://localhost:7001/audit?type=auth_failure&limit=50"

# 将审计日志导出为 CSV
curl -H "Authorization: Bearer <admin-token>" \
  "http://localhost:7001/audit/export?format=csv" -o audit.csv
```

### 客户端控制 API

设置 `--ctrl-port` 后，本地 HTTP 控制服务会暴露隧道状态：

```bash
# 启动客户端并在 7100 端口开启控制 API
wormhole client --local 8080 --ctrl-port 7100

# 或使用配置文件
wormhole client --config ~/.wormhole/tunnels.yaml --ctrl-port 7100

# 列出活跃隧道
wormhole tunnels list --ctrl-port 7100
# 或直接：
curl http://localhost:7100/tunnels

# 无需重启即可给运行中的 client 动态新增一条隧道
wormhole tunnels create db --local 5432 --protocol tcp --ctrl-port 7100
# 或直接：
curl -X POST http://localhost:7100/tunnels \
  -d '{"name":"db","local_port":5432,"protocol":"tcp"}'

# 从运行中的 client 删除一条隧道
wormhole tunnels delete db --ctrl-port 7100
# 或直接：
curl -X DELETE http://localhost:7100/tunnels/db
```

### 认证

HMAC 示例需在服务端环境中安全提供稳定的随机 `WORMHOLE_AUTH_SECRET` 和独立的 `WORMHOLE_ADMIN_TOKEN`。离开回环地址时请启用并验证 TLS。

Wormhole 支持三种认证模式：

```bash
# 简单预共享 Token 模式
wormhole server --host 127.0.0.1 --http-port 8081 --require-auth --auth-tokens token1,token2
wormhole client --server 127.0.0.1:7000 --local 8080 --token token1 --p2p=false

# HMAC-SHA256 签名 Token 模式（团队管理）
wormhole server --require-auth

# OIDC（例如 Google、Okta、Auth0）
wormhole server --require-auth \
  --oidc-issuer https://accounts.google.com \
  --oidc-client-id <your-client-id>

# OIDC 角色 claim 默认只映射 member/viewer。若确实要允许 IdP claim
# 授予 Wormhole admin（与 --admin-token 保护的 Admin API 权限体系无关），需显式开启：
wormhole server --require-auth \
  --oidc-issuer https://accounts.google.com \
  --oidc-client-id <your-client-id> \
  --oidc-role-claim wormhole_role \
  --oidc-allow-admin-role

# 使用独立 Token 保护管理 API
wormhole server --admin-token my-admin-secret
```

### 登录（OIDC 设备码流程）

```bash
# 通过身份提供商登录——终端会打印浏览器登录 URL，登录成功后 Token 保存到本地
wormhole login \
  --issuer https://accounts.google.com \
  --client-id <client-id> \
  --server tunnel.example.com:7000

# 之后运行 client 命令会自动使用已保存的 Token
wormhole client --server tunnel.example.com:7000 --tls --local 8080
```

### 多隧道配置文件

创建 `~/.wormhole/tunnels.yaml`：

如需发布端令牌，请通过 `WORMHOLE_TOKEN` 提供。下列命名隧道均未启用访客保护。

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
# 根据配置文件启动所有隧道
wormhole client --config ~/.wormhole/tunnels.yaml --ctrl-port 7100

# 无需重启即可热重载隧道（在 YAML 中增删隧道后执行）：
kill -HUP <wormhole-pid>

# 列出正在运行的隧道
wormhole tunnels list --ctrl-port 7100
```

### 持久化存储

HMAC 示例需在服务端环境中安全提供稳定的随机 `WORMHOLE_AUTH_SECRET` 和独立的 `WORMHOLE_ADMIN_TOKEN`。离开回环地址时请启用并验证 TLS。

默认情况下，Wormhole 使用内存存储，服务重启后数据会丢失。如果需要持久化团队和 Token 吊销数据，可以启用 SQLite 存储：

```bash
# 使用 SQLite 持久化（默认路径：~/.wormhole/wormhole.db）
wormhole server --require-auth --persistence sqlite

# 指定自定义数据库路径
wormhole server --require-auth \
  --persistence sqlite \
  --persistence-path /var/lib/wormhole/data.db

# Redis 后端持久化：在 HA 节点之间共享团队/吊销状态
# （见下方"Redis 多节点路由"）；若未单独设置 --auth-redis-addr，
# 会回退使用 --cluster-redis-addr
wormhole server --require-auth \
  --persistence redis \
  --auth-redis-addr redis.internal:6379
```

持久化存储会保存：
- 团队信息
- 已吊销的 Token 黑名单（Redis 模式下吊销记录通过 TTL 自动过期，无需清理任务）

### 审计日志

```bash
# 启用内存审计日志（环形缓冲区，10000 条事件）
wormhole server --audit

# 启用 SQLite 持久化审计日志
wormhole server --audit --audit-persistence sqlite --audit-path /var/log/wormhole/audit.db

# 查询最近的认证失败事件
curl -H "Authorization: Bearer <token>" \
  "http://localhost:7001/audit?type=auth_failure&limit=20"

# 将完整审计日志导出为 CSV
curl -H "Authorization: Bearer <token>" \
  "http://localhost:7001/audit/export?format=csv" -o audit.csv
```

### Redis 多节点路由

两节点必须使用相同的非空随机 `CLUSTER_SECRET`，节点地址指向各自的内部 HTTP 监听端口。此示例仅用于隔离网络，不支持访客保护。

```bash
# 节点 1
wormhole server \
  --cluster-backend redis \
  --cluster-redis-addr redis.internal:6379 \
  --cluster-secret "$CLUSTER_SECRET" \
  --persistence redis \
  --domain tunnel.example.com \
  --cluster-node-addr 10.0.0.1:80

# 节点 2（同一个 Redis + 集群密钥，NodeID 未设置时默认取 os.Hostname()）
wormhole server \
  --cluster-backend redis \
  --cluster-redis-addr redis.internal:6379 \
  --cluster-secret "$CLUSTER_SECRET" \
  --persistence redis \
  --domain tunnel.example.com \
  --cluster-node-addr 10.0.0.2:80
```

每个节点会：
- `--cluster-node-id` 未设置时默认取本机主机名，避免多个节点意外共用空字符串 ID
- 每 30 秒向 Redis 发送一次心跳，并在同一周期内重新注册（刷新 TTL）它当前持有的每一条路由——子域名、hostname、path 前缀均一视同仁——确保长连接的隧道不会从共享状态存储中静默过期
- 在 Redis 中查找未知的子域名/hostname/path，并通过 `httputil.ReverseProxy` 将 HTTP 请求代理给真正持有该路由的节点，转发时附带 `--cluster-secret` 头，拒绝伪造的节点间代理流量；Redis 集群缺少该共享密钥会直接启动失败
- 配置了 `--persistence redis` 后，在某一节点吊销 Token 或更新团队信息会立即对所有其他节点可见（没有传播延迟）；若未单独设置 `--auth-redis-*`，会回退使用 `--cluster-redis-addr`/`--cluster-redis-password`/`--cluster-redis-db`
- 在 `GET /health` 中暴露 Redis 连接状态（`cluster.state_store_healthy`）；状态存储不可达时整体状态会降级为 `"degraded"`
- 重连时，如果原持有者的会话已经失效（mux 已关闭），会立即回收对应的子域名/hostname/path，而不是返回一次虚假的冲突错误
- 客户端断开连接时清理其在 Redis 中的路由
- **TCP 隧道仅限节点本地**：TCP 隧道只能通过客户端当前连接的那个节点访问（不像 HTTP/WebSocket 那样支持跨节点代理）——如果需要 TCP 隧道的 HA 能力，请在各节点地址/端口前面自行部署支持 TCP 的负载均衡器（例如 HAProxy 的 `mode tcp`）

### 检查器 API（客户端）

```bash
# 列出捕获的记录
curl http://localhost:4040/api/inspector/records

# 获取记录详情
curl http://localhost:4040/api/inspector/records/:id

# 获取检查器统计
curl http://localhost:4040/api/inspector/stats

# 清空所有记录
curl -X POST http://localhost:4040/api/inspector/clear

# 切换捕获开关
curl -X POST http://localhost:4040/api/inspector/toggle

# 实时流（WebSocket）
wscat -c ws://localhost:4040/api/inspector/ws
```

## 开发

### 从源码构建

```bash
# 克隆仓库
git clone https://github.com/lucientong/wormhole.git
cd wormhole

# 构建
make build

# 运行测试
make test

# 代码覆盖率
make test-coverage

# Lint 检查（需要 golangci-lint）
golangci-lint run ./...
```

### 项目结构

```
wormhole/
├── cmd/
│   ├── wormhole/     # CLI 入口（Cobra）
│   ├── server/       # 独立服务端入口（薄包装层）
│   └── client/       # 独立客户端入口（薄包装层）
├── pkg/
│   ├── client/       # 客户端核心（配置、连接、持久化）
│   ├── server/       # 服务端核心（配置、路由、处理器、TLS、管理 API）
│   ├── tunnel/       # 核心隧道（多路复用器、帧编解码、流）
│   ├── inspector/    # 流量检查（捕获、存储、WebSocket）
│   ├── p2p/          # P2P 直连（STUN、打洞、端口预测）
│   ├── proto/        # 控制协议（JSON 消息）
│   ├── auth/         # 认证授权（HMAC Token、角色、权限）
│   ├── version/      # 构建版本信息
│   └── web/          # 嵌入式 Web UI
├── web/              # 前端源码（SolidJS）
├── docs/             # 架构文档
├── deployments/      # Docker、systemd 配置
└── scripts/          # 构建和安装脚本
```

## 安全

Wormhole 在设计时充分考虑了安全性，但作为一个将本地服务暴露到公网的隧道工具，正确的配置至关重要。

### 安全特性

| 特性 | 说明 |
|------|------|
| **TLS 加密** | HTTP 监听和隧道控制通道通过 TLS 1.2+ 加密，支持 Let's Encrypt 自动证书或手动证书；客户端支持 `--tls` / `--tls-insecure` / `--tls-ca` |
| **P2P 端到端加密** | X25519 ECDH 密钥交换 + AES-256-GCM 认证加密，保护 P2P 直连数据 |
| **HMAC-SHA256 Token** | 签名的团队 Token，支持过期和吊销 |
| **OIDC** | OIDC Discovery + JWKS JWT 验证；基于 claim 的团队/角色映射；不存储任何密码 |
| **RBAC 权限控制** | 基于角色的访问控制（admin / member / viewer）；写操作（注册/关闭隧道）要求 `PermissionWrite`——`viewer` Token 在服务端直接被拒绝，而不只是前端隐藏入口 |
| **速率限制** | 认证失败后自动封锁 IP |
| **Token 吊销** | 支持单个 Token 黑名单 + 团队级批量吊销（基于版本号），配合持久化存储 |
| **常量时间比较** | Admin Token 使用 `crypto/subtle` 比较，防止时序攻击 |
| **请求限制** | MaxHeaderBytes 和请求体大小限制，缓解 DoS 攻击 |
| **审计日志** | 结构化事件日志（认证/隧道/P2P），支持 SQLite 持久化、Admin API 导出，以及可配置的保留期清理（`--audit-retention-days`，默认 90 天） |
| **Metrics 保护** | `/metrics` 与其余管理 API 共用同一套认证机制，绝不会未授权对外暴露 |
| **子域名原子申请** | 子域名申请是原子操作（本地 map / Redis `SETNX`）；与存活所有者的真实冲突会拒绝新连接，而不是悄悄覆盖已有路由 |
| **集群共享密钥** | `--cluster-secret` 校验节点间代理请求（`X-Wormhole-Cluster-Secret`），防止伪造的节点间流量注入 |
| **跨节点吊销共享** | `--persistence redis` 让团队信息和 Token 吊销黑名单在所有节点间共享、即时可见，无跨节点传播延迟 |

### 部署检查清单

HMAC 示例需在服务端环境中安全提供稳定的随机 `WORMHOLE_AUTH_SECRET` 和独立的 `WORMHOLE_ADMIN_TOKEN`。离开回环地址时请启用并验证 TLS。

> ⚠️ **请勿在生产环境中使用默认配置。** 按照以下清单加固你的部署。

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

- [ ] **启用 TLS**（`--tls`）：不启用 TLS 时，所有流量（包括认证 Token）都是明文传输。生产环境必须启用 TLS。
- [ ] **启用认证**（`--require-auth`）：不启用认证时，任何人都可以在你的服务器上创建隧道。
- [ ] **设置强密钥**（`--auth-secret`）：使用至少 32 个随机字符。该密钥用于签名所有团队 Token。
- [ ] **保护管理 API**（`--admin-token`）：未设置时，本机其他进程也能访问管理 API。
- [ ] **使用持久化存储**（`--persistence sqlite`）：确保 Token 吊销记录在服务器重启后不会丢失。
- [ ] **启用审计日志**（`--audit --audit-persistence sqlite`）：保留认证事件和隧道生命周期的持久化记录。

管理 API 保持绑定 `127.0.0.1`。

### 安全注意事项

#### 隧道控制链路 TLS

开启 `--tls`，或同时配置 `--require-auth` 和真实域名时，默认启用 `--tunnel-tls`。任一已启用 TLS 的监听器初始化失败，服务端都会退出，即使未要求认证。关闭 TLS 时凭据可能以明文传输。使用 AutoTLS 时需为 HTTP-01 留出 80 端口，HTTPS 使用独立端口。

#### P2P 模式

P2P 直连使用**端到端加密**，基于 X25519 ECDH 密钥交换和 AES-256-GCM 认证加密。密钥交换通过服务器的信令通道完成，但服务器无法获知共享密钥——仅中继公钥。加密方案包括：

- **X25519 ECDH** 密钥协商，每次会话独立的前向安全
- **AES-256-GCM** 认证加密，保护所有数据包的机密性和完整性
- **HMAC-SHA256** 认证打洞探测包，防止注入攻击
- **HKDF-SHA256** 密钥派生，加密密钥和探测认证密钥分离

**两种 P2P 场景，两条不同的流量路径。** 公网访客（浏览器、curl 等普通 HTTP 客户端）访问你的隧道 hostname 时永远无法打洞——服务器物理上不可能替一个任意的 HTTP 客户端做 NAT 穿透——所以这条流量始终走加密中继。P2P 真正加速的是 **`wormhole connect`**：当对端也是一个 `wormhole client` 时，双方打洞成功后所有数据全程走端到端加密的 UDP 直连通道，服务器只用于信令（不会看到任何一个字节的隧道流量）。如果打洞失败或 P2P 通道之后中断，`wormhole connect` 会直接关闭本地监听，而不是悄悄降级到中继——connect 模式没有中继兜底路径（服务器从未为这类会话注册过隧道），所以 P2P 路径丢失就意味着连接真的断了，需要重试。

`wormhole connect` 与 P2P 加速数据面底层共用的可靠 UDP 传输（`UDPMux` + `UDPStream`）采用 RFC 6298 风格的自适应重传（SRTT/RTTVAR/RTO 估算 + 按段指数退避），替代固定超时时间，在真实网络抖动和丢包下吞吐能平滑退化，不会因固定超时过短而过度重传、也不会因固定超时过长而恢复迟缓。

对于 Symmetric+Symmetric NAT 组合，信令服务器会预测一小组可能的对端端口，双方 client 会把这些 candidate endpoints 和主 public endpoint 放进同一个 UDP 打洞循环里轮流探测。这样能提高直连命中率，但不会改变兜底语义：超时前没有任何探测响应时，`wormhole connect` 仍会报告直连失败。

```bash
# 禁用 P2P，强制所有流量走加密的中继通道
wormhole client --local 8080 --p2p=false

# 直接连接另一个 client，设计上没有中继兜底
wormhole connect <对方子域名> --local 9090
```

**诊断 NAT 兼容性**：`wormhole nat-check` 独立运行 STUN 探测（不需要连 Wormhole server），打印你的 NAT 类型、是否可穿透，以及常见网络环境的速查表（家庭宽带、运营商级 NAT、企业网络、云 VPS 等）。当 `wormhole connect` 总是降级到中继时，先跑一下这个命令排查——只要有一端是 `Symmetric`，答案就在这里：

```bash
wormhole nat-check
wormhole nat-check --timeout 15   # 网络较慢时，给 STUN 多留点时间
```

#### 流量检查器

流量检查器会捕获并展示 HTTP 请求/响应数据。在生产环境中：

- **不要在面向公网的部署中启用检查器**
- Inspector 保持绑定 `127.0.0.1`。即使请求头已脱敏，URL 和正文仍可能包含敏感信息。
- CORS 默认限制为 localhost 来源
- 无论上述配置如何，敏感请求头（`Authorization`、`Cookie`、`Set-Cookie`、`Proxy-Authorization`、`X-Api-Key` 等）在捕获的请求/响应中都会被脱敏打码，单条记录的默认正文捕获上限为 256KB

#### 未配置 Token 的管理 API

如果未配置 `--admin-token`，管理 API **仅允许回环地址**（`127.0.0.1` / `::1`）发起的请求。非回环请求将被拒绝并返回 403 错误。这意味着：
- 本地访问（如 `curl http://localhost:7001/stats`）无需 Token 即可使用
- 远程访问需要配置 `--admin-token`


管理 API 保持绑定 `127.0.0.1`。

生产环境请务必配置 `--admin-token`。

#### 子域名随机性

自动生成的子域名使用 64 位加密随机数（`crypto/rand`），产生 16 字符的十六进制字符串，使暴力猜测子域名在计算上不可行。

## 更新日志

完整发布历史见 [CHANGELOG_zh.md](CHANGELOG_zh.md)。

## 贡献

欢迎贡献！开发流程、测试规范以及如何提交 PR，见 [CONTRIBUTING.md](CONTRIBUTING.md)（英文）。

## 许可证

Apache License — 详见 [LICENSE](LICENSE)。
