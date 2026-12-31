# 更新日志

本文件记录 Wormhole 每个版本的重要变更。使用说明见 [README_zh.md](README_zh.md)，当前系统架构见 [docs/architecture_zh.md](docs/architecture_zh.md)。

**[English](CHANGELOG.md)**

## v0.8.2

**先升级发布隧道的客户端，再升级中继。** v0.8.1 客户端即使返回 200 也可能静默截断上传或下载。遇到旧客户端时，新中继拒绝 HTTPS 注册，对 WebSocket 升级、长度未知或超过 256 KiB 的 HTTP 正文返回 502。响应被拒绝时，后端可能已完成写入，重试前先核对。两端升级后再启用新能力。

- 兼容端点可复用 HTTP 流。流控补发窗口额度，限制排队缓冲。本地 HTTPS/WSS 校验证书及主机名，`--local-ca` 独立于中继 TLS。
- 单节点 HTTP/WS 隧道可在转发前校验 `X-Wormhole-Visitor`，与发布端认证、应用凭据相互独立。限制与轮换方式见[访客保护和 JSON 示例](README_zh.md#访客保护与本机-json-命令)。
- `client --json` 输出就绪事件，`tunnels` 和 `inspect` 支持本机 JSON 自动化。回放可能重复写入，两个免鉴权接口都应限于可信主机的回环地址。
- 即使发布端认证可选，TLS 初始化失败也会终止启动。加强转发头处理和 OIDC 校验，更新 Go 依赖并使用 Go 1.26.12 构建。
- 无 CGO 构建支持将吊销记录和审计事件写入 SQLite。升级前备份旧库并确保目录可写入 WAL 辅助文件。非 root 容器的 HTTP 端口改为 8080。请核对卷权限和 systemd 路径，参见[部署说明](README_zh.md#服务器部署)。软件包附第三方许可声明。

## v0.8.1

安全修复：自定义 hostname 路由现在会直接拒绝落在服务器自身基础域名内的值（等于该域名，或形如 `"<label>.<域名>"`）。`Router.Route` 的匹配顺序是自定义 hostname 表优先于 subdomain 表，此前任何已连接的客户端都可以注册一个类似 `victim.<你的域名>` 或 `admin.<你的域名>` 的 hostname，从而劫持别的租户的子域名流量——甚至是保留字子域名——完全绕过子域名归属校验和 `--reserved-subdomains` 保护。这是对 v0.8.0 的一次独立后续复核（`docs/personal/review-v0.9.md`）中发现的问题，也是该轮复核中唯一的 HIGH 级问题。

同一轮复核还发现了若干较小的健壮性问题，均已在本版本修复：P2P 活跃会话检查现在始终比较解析后的 IP/端口，而不是原始地址字符串，避免同一个 peer 因地址的两种不同文本形式被误判为"不同 peer"，进而触发不必要的重新打洞和健康会话重装；mux 控制帧因控制队列打满而超时丢弃时（`sendPong`/`sendWindowUpdate`），现在可以通过 `Mux.CtrlFrameDrops()` 观测到丢弃计数，不再悄无声息地消失；集群裂脑摘除本地路由时，现在会同步清理客户端自己的隧道记录中对应的字段（或整条移除），不再留下一个"看起来活着、实际零流量"的半死隧道；P2P candidate 端点的地址拼接改用 `net.JoinHostPort`，修正了 IPv6 格式问题；自动分配的 subdomain 遇到（概率极低的）碰撞时现在会重试若干次，而不是直接拒绝连接。

## v0.8.0

P5 深度加固收官：本版本将原计划 v0.7.1-v0.7.5 的加固批次合并为一次 v0.8.0 发布。Wormhole 现在会在 hostname/path-prefix 进入路由表或集群状态前做格式校验，拒绝非法 DNS label、端口/通配符/控制字符、路径穿越、query/fragment 分隔符和畸形 path 值。Redis 集群启动时现在必须配置 `--cluster-secret`，未认证的节点间代理从"显著告警"提升为 fail-fast 配置错误；架构文档中的 Redis 路由申请描述也已更新为当前的原子 Lua 脚本实现，不再保留旧的 `SETNX` 表述。

HA 与数据面韧性也同步加固。当某节点心跳刷新自己认为拥有的路由时，如果 Redis 确认该路由已经被另一个存活 owner 赢得，失败节点会只摘除自己的本地陈旧 route，并从心跳重试列表移除该条目，不会删除 Redis 中获胜节点的 route。`sendPong` 与 `sendWindowUpdate` 遇到满控制队列时不再无限阻塞；客户端 raw proxy 在 context 取消时会主动关闭本地连接；P2P 会话遇到同一 peer 的重复迟到通知时会跳过重装，如果 peer 地址确实变化，仍允许新的打洞尝试。

P2P 与 OIDC 也完成了针对性加固。对于 Symmetric+Symmetric NAT 组合，服务端预测的 candidate endpoints 现在会和主 endpoint 一起进入真实 UDP 打洞循环，并新增测试覆盖"只有预测候选响应时仍能成功"的场景。OIDC JWKS 缓存刷新现在具备 singleflight 语义；OIDC 角色映射默认不再因为 claim 写了 `admin` 就授予 Wormhole `admin`，需要显式配置 `--oidc-allow-admin-role`（或 `server.yml` 的 `oidc.allow_admin_role`）才允许该映射生效。README、architecture 与包级文档均已同步。

## v0.7.0

文档与学习性：README 的 Quick Start 现在提供一份可直接照抄的三终端本地闭环流程（server → 本地服务 → client → `curl` 验证），全程在 `localhost` 上完成，无需域名也无需部署；同时补上了 `wormhole nat-check` 的专门用法说明。`docs/architecture.md` 新增"调试与运维手册"章节——日志级别调节、Admin API 导览、值得配置告警的 Prometheus 指标，以及常见故障特征及排查方向的对照表；其"测试策略"章节也同步更新，反映了 v0.6.13 新增的全链路端到端 / P2P 信令端到端 / fuzz 测试层次。`pkg/auth`、`pkg/client`、`pkg/server` 三个包都新增（`pkg/auth` 是大幅扩充）了包级 `doc.go`，覆盖各自的组合结构、请求生命周期与关键扩展点，现在对这三个包跑 `go doc` 能看到真正有用的总览，而不是一行占位说明。新增 `CONTRIBUTING.md`，为外部贡献者说明开发流程、代码风格与测试约定。此外：过去几个版本代码注释里散落的内部评审编号简写（如 `NS-04`、`NDP-06`）已全部扫描清理，改写为不依赖编号的自然语言描述——纯注释改动，无行为变化。

## v0.6.13

测试体系加固：新增全链路端到端测试，用真实 TCP 连接起一对真实的 server + client（鉴权、隧道注册、HTTP 代理、优雅关闭全流程），不再只靠组件级测试来兜底两者接线上的回归。配套新增 `wormhole connect` 集成测试，启动两个真实 client 对接一个真实 server，走完整的 P2P offer/answer 信令链路，断言的是（在当前沙箱化 CI 环境下会回退到 relay 的）最终结果和 `wormhole_p2p_connections_total` 指标，而不是内部状态。为两个直接解析攻击者可控字节流的解码器——隧道帧头与控制消息 envelope——新增 fuzz target，用已有的畸形输入回归用例做种子，现在每次 CI push 都会额外跑一小段限定时长的 fuzz（在 `go test` 本身覆盖种子语料库之外），持续寻找新的崩溃输入。`wormhole tunnels create/delete/list` 与 client 的 SIGHUP 配置热重载路径（此前只能手动验证）现在都有了直接的单元测试覆盖；热重载逻辑顺势从信号处理函数里拆成了独立、可测试的 `reloadClientConfig` 函数。

## v0.6.12

HA 正确性与多租户：向集群状态存储注册路由时，若失败原因不是真正的冲突（例如 Redis 短暂不可用），该路由不再被静默丢弃——而是保留下来，在此后的每次心跳中持续重试直至成功，修复了此前 Redis 抖动后客户端可能永久对集群其它节点不可见的缺口（自愈机制同时配有 `wormhole_cluster_route_sync_failures_total`/`wormhole_cluster_route_conflicts_total` 两个指标用于可观测性，后者专门标记"重试后的注册其实撞上了真实冲突"这一更罕见的场景）。Redis 路由注册现在是单条原子 Lua 脚本，取代了此前 `SETNX` 再 `SET` 的两步操作，消除了并发查询或注册过程中崩溃时可能出现的"路由已保留但尚不可解析"的窗口。回收因会话异常退出（未走正常断连流程）而遗留的 subdomain/hostname/path 时，现在还要求回收方与原持有者属于同一个 team（或双方任一方没有 team），避免另一个 team 在原持有者重连的窗口期内抢先占用其路由。新增 `--reserved-subdomains`（默认含 `admin`/`api`/`www`/`status`/`metrics`/`health`），防止运营方自用的子域名被抢先注册的 team 占用；admin 角色 token 不受此限制。`wormhole connect` 的 P2P 信令若发现目标连接在*另一个*集群节点上，现在会返回明确的"目标在其他节点，回退至 relay"提示，而不是容易误导的"未找到"（真正的跨节点 P2P 信令仍不支持——对端的 NAT/地址/密钥信息只存在于其所在节点自己的内存中）。通过 Admin API 刷新/延长 token 现在会写入审计事件（`token_refreshed`）；`/audit/export` 的 `limit` 参数不再被 `/audit` 自身面向交互式分页的 1000 条上限静默截断，现在支持批量导出，上限提升至 100000 条（默认 10000）。

## v0.6.11

数据面韧性加固：P2P 会话建立时会先关闭旧的连接/UDP socket/accept 循环再安装新会话，并防止并发打洞尝试互相竞争——此前重试或竞态的 offer 可能留下孤儿会话继续运行，造成资源泄漏。P2P 加密层新增滑动窗口反重放校验（在解密前拒绝重复或过旧的包，窗口内的乱序包仍会被接受）——此前仅靠 GCM tag 校验无法防御无连接传输上的重放攻击。TCP mux 现在将控制帧（`WINDOW_UPDATE`/`PING`/`PONG`/`HANDSHAKE`）放入独立通道并优先于批量 `DATA` 帧发送，双向打满的连接不会再因数据积压而饿死本应解除阻塞的心跳/流控消息（`CLOSE` 帧仍与 `DATA` 共用队列，保证它永远不会抢在该流自己尚未发出的数据前被投递）。客户端（relay 与 P2P 两条路径）与服务端控制面现在都对并发入站 stream 数设置了可配置上限，防止突发的 stream 开启耗尽 goroutine。此外：删除了从未被读取的死配置项 `EnableFlowControl`；客户端本地拨号失败时不再向对端当作纯 HTTP/TCP 字节流处理的 stream 里写入裸 protobuf 响应；客户端应用层心跳现在会校验回显的 ping ID，而不是把任何读到的响应都当作成功。

## v0.6.10

安全加固：集群节点间的密钥头（`X-Wormhole-Cluster-Secret`）在请求转发给隧道客户端的本地服务之前会被剥离，共享密钥不再可能泄露进用户内网或应用日志。Token 吊销检查改为 fail-closed——校验期间 Redis/SQLite 故障会拒绝该 token，而不是在无法确认吊销状态时静默放行。认证失败对客户端统一返回笼统的 "authentication failed"（具体原因只写入服务端日志），避免被用来枚举 token 状态。客户端自选的子域名在路由/存储前会按 DNS label 规则校验，拒绝可能产生异常路由或向日志注入控制字符的非法值。启动 Redis 集群时，缺少 `--cluster-node-addr` 会直接快速失败，未设置 `--cluster-secret` 会发出显著告警（否则节点间代理是未认证的）。

## v0.6.9

Client 侧重构：此前 ~2100 行的 `Client` 现在降级为组合根，由 `RelayClient`（控制面连接、含 token 刷新的鉴权、单/多隧道注册、心跳、重连循环）与 `P2PSession`（`wormhole connect` 的 NAT 探测、ECDH 密钥交换、打洞、P2P 数据面）承接。两者都只通过 `Client` 实现的两个小型接口（`localForwarder`/`statsRecorder`）依赖它，`P2PSession` 回调 `RelayClient` 也只经过最小化的 `RelayChannel` 接口——三者互不知道对方的具体类型。原来同时保护两个子系统的一把锁，现在拆成各自精确对应保护范围的两把锁。这与下方 v0.6.8 的 server 侧重构相呼应，也是同一次重构的收尾。

## v0.6.8

Server 侧重构：此前 ~2200 行的 `Server` 现在降级为组合根，由三个独立组件承接：`TunnelRegistry`（客户端会话生命周期、本地/集群路由、TCP 端口分配、集群心跳）、`ProxyService`（HTTP/WebSocket/TCP 数据面转发与并发流预算）、`P2PBroker`（`wormhole connect` 的 offer/result 信令编排）。Admin API 的 `/stats`/`/health`/`/clients`/`/tunnels` 接口现在改为调用 `TunnelRegistry` 的公开方法，不再直接伸手进 `Server` 内部。跨节点转发同时新增 `validateClusterNodeAddr`，在拼接转发目标前先校验为纯 `host:port`——防止状态存储中的异常条目被拼入意料之外的 scheme/用户信息/路径。

## v0.6.7

`Server` 在 `Start(ctx)` 中派生出一个可取消的根 context，并在 `Shutdown()` 的第一步取消它，因此服务端调用树深处此前硬编码等待固定超时的几个位置（认证握手接受、TCP 端口分配、P2P 对端通知、TCP 隧道流打开）在关闭时会立即响应取消，不再需要等自身的固定超时（如认证超时）才返回。`tunnel.Stream` 新增 `ReadContext`/`WriteContext`，持有可取消 ctx 的调用方现在能中断正在阻塞的 `Read`/`Write`——普通的 `Read`/`Write` 仍以不可取消的 context 委托给它们，因此数据面热路径（`io.Copy` 等）不会有任何额外开销。同样的修复也应用到了客户端 14 处存在相同缺口的控制面 RPC（认证、注册、心跳、统计、关闭、P2P offer/result）。

## v0.6.6

`Mux.sendData` 现在复用一个池化的 32KB payload 缓冲区，替代每次 `Stream.Write` 都重新分配（隔离基准测试显示单次发送内存占用降低 99.7%，吞吐 +72%）。服务端 HTTP 响应体/WebSocket/TCP 隧道转发与客户端转发（包括 `wormhole connect`）统一由裸 `io.Copy` 改为池化的 `io.CopyBuffer`，隔离基准测试显示单次拷贝内存占用降低 88.5%，此前被吞掉的拷贝错误现在会以 debug 级别记录。修复了 Inspector 的一个 OOM 风险：读取请求/响应正文时此前没有任何大小上限（尽管代码注释声称有），现已用配置的 `MaxBodySize` 限定。

## v0.6.5

HTTP/管理监听改为带超时的 `Shutdown(ctx)` 优雅关闭，而非进程直接退出；双向代理（WebSocket/TCP）任一方向出错即触发双侧收尾，不再需要等对端超时才释放连接；新增 `--max-concurrent-streams`/`--max-streams-per-client`，超出上限直接拒绝新流而非无限排队；控制消息解码器拒绝畸形的 `UNKNOWN` 类型空控制帧，同时继续放行携带 payload 的、面向未来兼容的未知类型；新增 `--min-client-version` 语义化版本门禁，以及服务端真实能力集广播（`p2p`/`multi-tunnel`/`cluster`/`audit`），client 不再盲目假设可选特性一定存在；删除从未接线的连接池死代码；`--protocol` 可选值中移除 udp（服务端从未实现 UDP 数据面），现在会显式报错而非静默降级；新增 `wormhole tunnels create/delete`，支持给运行中的 client 命令式增删隧道；新增 `wormhole server -c server.yml`，服务端配置文件支持与客户端保持一致。

## v0.6.4

HA 二期：集群心跳每轮同时重新注册（刷新 TTL）该节点持有的每一条路由，修复长连接下路由从 Redis 静默过期的问题；hostname/path 前缀路由现已索引进 Redis，可跨节点访问，不再局限于子域名；`ClusterNodeID` 未设置时默认取 `os.Hostname()`；新增 `--cluster-secret` 校验节点间代理请求；新增 `--persistence redis`，团队/Token 吊销状态跨节点共享、即时失效；`/health` 新增 Redis 连接状态（`cluster.state_store_healthy`，不可达时整体状态降级）；客户端重连时立即回收陈旧持有者的子域名/hostname/path，不再遇到虚假冲突；文档明确 TCP 隧道在 HA 下仅节点本地可达。

## v0.6.3

安全加固：RBAC 写权限检查（viewer 不能再注册/关闭隧道）；隧道控制链路 TLS 与 HTTP 数据面 TLS 解耦，`--require-auth` 配合真实域名时默认开启（配置错误时启动失败而非静默明文）；子域名注册改为原子的、集群一致的申请，真实冲突拒绝新连接而非悄悄覆盖已有路由；修复 token 过期计算的数据竞争，补齐吊销黑名单的周期清理调度；OIDC 显式拒绝 `alg: none` 并校验 `nbf`（带时钟容差）；Inspector 默认对敏感请求头脱敏，并下调默认正文捕获上限；`/metrics` 现在需要管理员认证；审计日志补齐认证成功/IP 封禁/Token 生成/IP 解封事件，并支持可配置的保留期清理（`--audit-retention-days`），同时在 `/stats` 新增 `audit_store_errors` 计数，使审计持久化失败不再无声无息。

## v0.6.2

P2P 数据面接入与传输优化：新增 `wormhole connect <子域名>` 命令，两个 `wormhole client` 打洞后流量全程 P2P 直连（server 只做信令，不转发一个字节）；可靠 UDP 传输从固定重传超时升级为 RFC 6298 风格自适应 RTO + 按段指数退避；发送/接收路径降拷贝（加密直写目标 buffer、消除冗余拷贝）；删除已被取代的单流 ARQ 实现。

## v0.6.1

正确性闭环：可靠的连接丢失检测（mux 关闭通知 + 心跳触发强制重连）、真正生效的多隧道路由（端到端接线分发）、修复 P2P 信令帧不匹配、P2P 接收缓冲背压（带超时的阻塞交付 + 消费者卡死时 RST）、TCP 端口分配失败拒绝注册、可靠的 P2P 建流握手（SYN 重传 + SYN-ACK，此前只要一个 SYN 包在丢包环境下丢失，连接就会悄无声息地"半开"卡死）、修复 WebSocket inspector 的数据竞争。**端到端 SSO 可用**：`wormhole login` 保存的凭证现在会被 `wormhole client` 自动加载（无需再手动 `--token`），access token 过期后通过 refresh token 静默续期（包括会话中途、断线重连场景），device flow 轮询请求补齐 `client_id`（符合 RFC 8628），`wormhole client` 未传 `--local`/`--config` 时会回退到默认配置路径。

## v0.6.0

P2（企业级能力）收尾：修复 22 项 lint 警告与若干安全扫描问题（显式处理错误返回、SQL 全参数化）；全部测试（含 race detector）通过，lint 与安全扫描均无告警。

## v0.5.4

HA / 多节点控制面：`StateStore` 接口（路由条目、节点心跳、失效节点驱逐）；单节点验证用的内存实现，以及用于生产集群的 Redis 后端实现；集群心跳 goroutine（30 秒间隔，2 分钟驱逐阈值）；跨节点 HTTP 反向代理；新增 `--cluster-node-id`/`--cluster-redis-addr` 等参数。

## v0.5.3

OIDC / OAuth SSO：OIDC Discovery + JWKS JWT 校验（RS256/ES256/ES384）；OAuth2 Device Code Flow；本地凭证持久化；`wormhole login` 子命令。

## v0.5.2

声明式隧道配置与生命周期管理：YAML 客户端配置文件；支持并行注册多个隧道；`SIGHUP` 热重载（差量对比增删隧道）；本地控制 API 暴露隧道状态；`wormhole tunnels list` 子命令。

## v0.5.1

审计日志增强：新增 6 种事件类型；可插拔的 `AuditStore`（内存环形缓冲区或 SQLite 持久化）；Admin API 查询（`GET /audit`，支持过滤）与导出（`GET /audit/export`，CSV/JSON）接口。

## v0.5.0

P2P 数据面完善：多路复用、可靠的 UDP 传输（自定义帧头，ARQ + 滑动窗口流控）；P2P 可用时客户端完全切换到该传输层，否则回退到 relay；按 NAT 类型排序的 peer 匹配；对称 NAT 场景下的端口预测候选；模拟丢包环境下的压力测试。

## v0.4.5

控制协议迁移到 Protobuf：完整消息 schema、生成的代码绑定、完整的 protobuf↔struct 适配层，以及带长度前缀的帧协议；为保持向后兼容自动回退到 JSON；解码性能提升约 4.2 倍。

## v0.4.0 – v0.4.4

初始的安全与核心能力基线：端到端 TLS、多协议 CLI（HTTP/HTTPS/TCP/WebSocket/gRPC）、连接数/配额限制、Prometheus 指标，以及最初的控制协议请求/响应生命周期（统计查询、隧道关闭、客户端优雅退出）。

## 更早期的开发

在上面这种"每个变更对应一个版本号"的规范建立之前，Wormhole 经历了一段初期开发阶段，主要包括：带多路复用的 TCP 隧道；带 TLS 与 Admin API 的 HTTP 主机路由；流量检查器 UI；P2P 基础原语（STUN、打洞、端口预测、信令）及其端到端集成（peer 匹配、数据传输、Relay→P2P 自动切换）；基于 HMAC Token 与角色权限的团队认证；以及 P2P 端到端加密（X25519 ECDH + AES-256-GCM，带 HMAC 认证的打洞）。
