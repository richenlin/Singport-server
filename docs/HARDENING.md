# Singport-server 安全加固与内核兼容设计

本文记录面板与内核的加固项、校验规则与设计取舍，便于运维自查与二次开发。

## 1. 认证与会话

| 项 | 实现 |
| --- | --- |
| 口令存储 | bcrypt 哈希（`util/password`），不可逆；旧明文口令在首次成功登录时自动升级为哈希 |
| 时序防护 | 用户不存在时执行与真实校验等价耗时的 `DummyCheck`，避免用户名枚举 |
| 登录限流 | 单 IP 5 次失败 / 10 分钟锁 15 分钟，指数递增至 24 小时；全站 100 次失败熔断 15 分钟；状态持久化到 `.login_guard.json` |
| 回环豁免 | 来自 `127.0.0.1` / `::1` 的请求不受限流，便于通过 SSH 隧道自救 |
| 代理头 | 默认忽略 `X-Forwarded-For` / `X-Real-IP`；仅当 `SINGPORT_TRUST_PROXY=true` 时采用，防止伪造 IP 绕过限流 |
| 会话 | 签名 Cookie（`gorilla/sessions`），不保存凭据；修改用户名/口令后重新签发会话 |
| Cookie 安全 | 面板自身终止 TLS 或 `SINGPORT_COOKIE_SECURE=true` 时自动加 `Secure` |

## 2. 响应头与缓存

- 全站响应头：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: same-origin`。
- 面板页面与 API 响应 `Cache-Control: no-store`（含凭据与实时数据）；静态资源按内容指纹 `?v=...` 长缓存，发版后浏览器不会命中旧 JS/CSS。
- 前端静态资源全部内嵌于二进制（`//go:embed`），不依赖外部 CDN 与字体。

## 3. 容器与进程

- `cap_drop: ALL`、`no-new-privileges:true`、`pids_limit: 512`、`mem_limit: 256m`、`memswap_limit: 384m`。
- 面板与 sing-box 同容器（`network_mode: host`），sing-box 由面板以子进程方式托管，随容器退出而终止。
- 渲染配置写入容器内 `bin/config.json`（不入持久化目录），容器重建后由数据库重新生成，避免配置漂移。
- 健康检查仅探测面板 HTTP 端口；内核存活由面板每 30 秒检查并自动重启。

## 4. 入站校验规则

保存入站时后端（`web/service/inbound.go`）与前端（`inbound_modal.html`）执行同一套校验，错误信息直接展示：

| 规则 | 说明 |
| --- | --- |
| 协议白名单 | vmess / vless / trojan / shadowsocks / dokodemo-door / socks / http / hysteria2 / anytls / tuic / shadowtls |
| 传输白名单 | tcp / ws / grpc / httpupgrade / http(h2)；拒绝 mKCP、QUIC 传输、XHTTP |
| 安全层 | none / tls / reality；拒绝 Legacy XTLS |
| REALITY | 仅 vless/trojan 且必须 `tcp`；需要 privateKey、至少一个 serverName、dest |
| TLS | 必须配置证书：文件路径成对存在（容器内 `os.Stat` 校验）或内联内容非空 |
| VLESS | 拒绝 `decryption != none`（sing-box 内核不支持 VLESS Encryption） |
| Trojan | 拒绝 `flow` |
| AnyTLS / TUIC | 必须 TLS 且证书有效；AnyTLS 需密码，TUIC 需 UUID + 密码 |
| ShadowTLS | 需密码、内层 UUID、握手站点/端口；内层端口不能等于外层端口，也不能与其他入站端口冲突 |
| Hysteria2 | 需认证密码；obfs 仅支持 `salamander` 且密码非空 |
| 端口 | 1–65535；同端口仅允许 TCP 与 UDP 各一个（按协议判断 socket 类型，TUIC/Hysteria2 记为 UDP） |
| 保存行为 | 更新时保留原 tag（流量统计按 tag 聚合），渲染失败会阻止内核重启并保留上一份可用配置 |

## 5. 内核兼容设计（sing-box）

- **配置渲染**（`singbox/config.go`）：面板以统一 JSON 存储入站，渲染为 sing-box 的 `inbounds` / `route` / `experimental.v2ray_api`；`sniffing` 渲染为路由 `action: sniff` 规则（sing-box 1.13+ 已移除入站级 sniff 字段）。
- **流量统计**：`experimental.v2ray_api.stats` 开启并按入站 tag 统计；gRPC 调用使用完全限定方法名 `/v2ray.core.app.stats.command.StatsService/QueryStats`（sing-box 注册的服务名与依赖里的 proto 包名不同）。指标名与 V2Ray 约定一致：`inbound>>>tag>>>traffic>>>uplink/downlink`。
- **ShadowTLS**：外层 `shadowtls` 入站 detour 到本机 `127.0.0.1:<内层端口>` 的 VLESS 入站；内层入站复用面板 tag，因此流量与配额计入该入站。
- **链接与导出**（`web/service/inbound_link.go`、`singbox.go`）：REALITY 公钥由私钥现场推导；自签证书自动 `insecure=1`；导出配置包含 reality/utls、transport、obfs、AnyTLS/TUIC 参数与 ShadowTLS detour 对。
- **模板迁移**：`singbox.IsLegacyTemplate` 检测旧格式模板（含 `api` / `routing`）并自动替换为 sing-box 模板。

## 6. 文件与路径安全

- 证书扫描仅限 `/etc/singport-server/certs` 与 `/certs` 两个目录，不递归、不接受任意路径输入。
- 证书校验仅检查文件存在性，不解析执行；证书内容由 sing-box 进程读取。
- 面板改密、端口修改等 CLI 操作直接读写 SQLite（`singport-server setting`），不依赖外部脚本。

## 7. 验证记录（发布前手工回归）

| 场景 | 预期 |
| --- | --- |
| VLESS + REALITY + Vision（sing-box 客户端） | 连通，流量计入对应入站 |
| Hysteria2（真实证书，严格校验） | 连通，流量计入 |
| Hysteria2 + salamander obfs | 连通（客户端带 obfs 参数） |
| AnyTLS / TUIC v5 / ShadowTLS v3 / VLESS+HTTPUpgrade | 用面板导出的 sing-box 配置连通 |
| 非法配置（kcp / xhttp / VLESS Encryption / xtls / trojan flow / 缺证书 / 端口冲突 / obfs 缺密码） | 保存被拒绝并返回中文原因 |
| 面板限流、回环豁免、登录失败锁定与解锁 | 行为与配置一致 |
| 模板迁移（旧 Xray 模板） | 首次启动自动替换为 sing-box 模板，内核正常启动 |

## 8. 已知限制

- 面板默认 HTTP；对外暴露请放在反向代理、SSH 隧道或 VPN 之后，或配置面板 TLS 证书。
- ShadowTLS 无通用 URI 链接，仅支持 sing-box 配置导出。
- Hysteria2 masquerade 在 sing-box 中的类型为 `string` / `file`（目录）/ `proxy`（URL），与旧版字段语义略有差异。
- 流量统计依赖自定义编译的 sing-box（`with_v2ray_api`）；使用官方 release 二进制时该功能不可用。
