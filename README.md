# Singport-server

![Go](https://img.shields.io/badge/Go-1.21-00ADD8?logo=go&logoColor=white)
![sing-box](https://img.shields.io/badge/sing--box-1.14.12-1F6FEB)
![Platform](https://img.shields.io/badge/Platform-linux%2Famd64-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)

Singport-server 是一个以 **sing-box 为服务端内核** 的代理控制面板：单个容器同时承载 Web 控制台与 sing-box 进程，提供入站管理、客户端链接/配置导出、每入站流量统计与配额、登录防爆破与证书续期等能力。面板与内核均为自研编排，客户端推荐使用 sing-box，也可兼容 Xray 系客户端（共享协议范围内）。

## 目录

- [特性](#特性)
- [架构](#架构)
- [快速开始](#快速开始)
- [配置参考](#配置参考)
- [运维手册](#运维手册)
- [构建与发布](#构建与发布)
- [客户端兼容性](#客户端兼容性)
- [安全模型与已知限制](#安全模型与已知限制)
- [文档](#文档)
- [许可证](#许可证)

## 特性

### 控制台界面

| 方面 | 说明 |
| --- | --- |
| 视觉 | 深色主题（`web/assets/css/theme.css`），字体自托管（IBM Plex Sans / Plex Mono / Saira Semi Condensed），不依赖外部 CDN |
| 入站创建 | 新建弹窗提供快速模板（VLESS+REALITY / VLESS+TLS+Vision / VLESS+TLS+HTTPUpgrade / Hysteria2 / AnyTLS / TUIC v5 / Trojan+TLS / VMess+WS+TLS / Shadowsocks）；按协议动态渲染表单，未知协议降级为原始 JSON 编辑 |
| 表单校验 | 前后端双重校验：端口范围、UUID/密码必填、REALITY 密钥、TLS 证书存在性、ShadowTLS 内层端口冲突、Hysteria2 obfs 密码等，错误信息直接显示在弹窗内 |
| 证书选择 | `POST /singport/inbound/certs` 自动扫描 `/etc/singport-server/certs` 与 `/certs`，下拉选择并标注「自签 / 到期日」；自签证书会在链接与导出配置里自动带 `insecure=1` |
| 兼容性提示 | 每个入站计算 `compat.singbox` / `compat.xray` 判定，列表卡片显示「sing-box ✓ / 仅 Xray」，弹窗内实时提示不可用原因 |
| sing-box 配置导出 | 入站菜单「复制 sing-box 配置」（`POST /singport/inbound/singbox/:id`）生成可直接粘贴的 `outbounds`（含 reality/utls、transport、tls.insecure、obfs、ShadowTLS detour 对） |
| 即时生效 | 保存入站后调用 `POST /singport/inbound/apply` 立即重启 sing-box 并反馈结果，无需等待轮询 |
| 适配 | 侧边栏在窄屏折叠为抽屉，表格与表单在手机上不横向溢出 |

### 协议与传输

| 协议 | 传输 | 说明 |
| --- | --- | --- |
| `vless` | tcp / ws / grpc / httpupgrade / http(h2) | Vision 的 flow 收敛为 `xtls-rprx-vision`（仅 tcp）；支持 REALITY |
| `vmess` | tcp / ws / grpc / httpupgrade / http(h2) | AEAD（alterId=0 为佳） |
| `trojan` | tcp / ws / grpc / httpupgrade | 可与 TLS / REALITY 组合；不支持 flow |
| `shadowsocks` | tcp / udp | 常用 AEAD 方法 |
| `socks` / `http` | tcp | 本地代理场景 |
| `dokodemo-door` | tcp / udp | 端口转发（渲染为 sing-box `direct` 入站） |
| `hysteria2` | QUIC (h3) | 支持 salamander obfs、masquerade、自签/ACME 证书 |
| `anytls` | TLS (tcp) | sing-box 原生协议（填充方案 + TLS），需证书 |
| `tuic` | QUIC (h3, udp) | TUIC v5，支持拥塞控制 / 0-RTT，需证书 |
| `shadowtls` | TLS 伪装 + 内层 VLESS | ShadowTLS v3：外层端口伪装握手，detour 到自动生成的本机 VLESS 内层 |

协议能力边界：

- **内核为 sing-box 1.14.12**：面板只生成 sing-box 能加载的配置；不支持的选项在保存时直接拒绝并给出替代方案。
- **REALITY** 仅绑定 TCP 入站（`vless` / `trojan`），开启时强制 `network=tcp`；渲染为 `tls.reality`（`handshake.server/server_port` + `private_key` + `short_id`）。
- **VLESS Encryption**（ML-KEM-768）不被 sing-box 内核支持：表单已移除，校验强制 `decryption=none`，旧数据打开编辑时自动关闭并提示。
- **传输白名单**：tcp / ws / grpc / httpupgrade / http(h2)；mKCP、QUIC 传输、XHTTP、Legacy XTLS、Trojan flow 不可用。
- **AnyTLS / TUIC / ShadowTLS** 为 sing-box 原生协议，Xray 客户端不支持。

链接生成（`web/service/inbound_link.go`）：

- `POST /singport/inbound/links` 返回全部入站，`POST /singport/inbound/link/:id` 返回单条；包含协议、端口、传输、安全层、特性标签、流量与完整 URI。
- 覆盖 `vless`、`vmess`、`trojan`、`shadowsocks`、`hysteria2`（含 obfs 参数）、`anytls`、`tuic`；ShadowTLS 无通用 URI，使用 sing-box 配置导出。
- REALITY 的 `pbk` 由入站私钥用 X25519 现场推导；自签证书的链接/导出自动带 `insecure=1`。

### 交付与运维

- **一条命令安装**：`install.sh` 完成镜像加载、证书准备、数据库初始化、编排渲染、入站生成与启动，并可安装 Caddy 证书续期同步任务。
- **三种形态**：ACME（域名 + Caddy）、自带证书、纯 REALITY（无证书、IP 直连）。
- **内核随镜像分发**：`vendor/singbox/sing-box-linux-amd64.gz`（sing-box 1.14.12，开启 `with_v2ray_api`）与 `vendor/xray/Xray-linux-64.zip`（仅作部署脚本的 x25519 辅助工具）入库并在构建时校验 SHA-256，不依赖上游 Release CDN。
- **离线迁移包**：`make release` 产出镜像 tar.gz、源码、安装脚本与 `SHA256SUMS`。
- **攻击面自查**：登录限流状态可读、可清；面板口令以 bcrypt 存储，可用 `singport-server setting -show` 校对。

## 架构

```
客户端（sing-box / Xray）
  │  TCP 4433 面板 / 入站端口
  ▼
singport-server 面板    Go 1.21 / Gin，单进程
  ├── web/guard      登录限流 + 全局熔断
  ├── web/session    签名会话（Cookie 不含凭据）
  ├── web/html       嵌入式前端（深色主题）
  └── singbox/       配置渲染（入站 → sing-box 配置）+ 进程管理
  │
  │  写入 bin/config.json，经 experimental.v2ray_api 的 gRPC Stats API 读取每入站流量
  ▼
sing-box 1.14.12   同一容器内的子进程（自定义构建 with_v2ray_api）
  ├── TCP 8443   VLESS + TLS + Vision / AnyTLS / HTTPUpgrade
  ├── TCP 3389   VLESS + REALITY + Vision
  ├── UDP 3389   Hysteria 2（可选 salamander obfs）
  ├── UDP 8443   TUIC v5
  └── TCP 443    ShadowTLS v3 → 127.0.0.1 内层 VLESS
  │
  ▼
/etc/singport-server   唯一持久化目录（singport-server.db、certs/、inbounds.json、限流状态）
```

面板与 sing-box 运行在同一个容器内（`network_mode: host`），sing-box 由面板以子进程方式启动并托管；入站以统一 JSON（`settings` / `streamSettings`）存于 SQLite，由 `singbox/config.go` 渲染成 sing-box 配置。宿主端口即入站端口，内核看到的是真实客户端地址，不做 NAT。

流量统计使用自定义编译的 sing-box（`with_v2ray_api`），暴露 `v2ray.core.app.stats.command.StatsService` gRPC 服务，指标名 `inbound>>>tag>>>traffic>>>uplink/downlink`，面板按 tag 累计到每个入站。

## 快速开始

### 前置条件

| 项 | 要求 |
| --- | --- |
| 主机 | Linux（Debian / Ubuntu 已验证），单机部署 |
| 权限 | root（需管理 Docker 与 `/etc/singport-server`） |
| Docker | 含 Compose v2 插件（使用 `docker compose` 子命令） |
| 依赖命令 | `openssl`、`ss`（`iproute2`）；`curl` 用于部署后验收 |
| 端口 | TCP `4433` / `8443` / `3389`，UDP `3389`；ACME 模式另需 TCP `80` / `443` |
| 域名 | 可选。有域名可获得 TLS 与 Hysteria2；无域名可只跑 REALITY |

### 方式 A：域名 + 自动证书（推荐）

```bash
git clone https://github.com/richenlin/Singport-server.git
cd Singport-server
sudo ./install.sh --domain p.example.com --email you@example.com
```

前置：域名的 A 记录已指向本机，且 80/443 空闲（脚本会探测，被占用则直接报错退出）。

### 方式 B：使用已有证书

```bash
sudo ./install.sh --domain p.example.com \
  --cert ./fullchain.pem --key ./privkey.pem
```

传入 `--cert/--key` 时不部署 Caddy，证书拷贝至 `/etc/singport-server/certs`。

### 方式 C：纯 REALITY（无域名、IP 直连）

```bash
sudo ./install.sh \
  --domain swdist.apple.com \
  --reality-dest swdist.apple.com:443 \
  --endpoint 203.0.113.10 \
  --no-tls --no-hy2
```

| 参数 | 作用 |
| --- | --- |
| `--domain` | 此形态下仅作 REALITY 的 `serverNames` 与链接 `sni`，必须是真实存在且支持 TLS 1.3 的站点 |
| `--reality-dest` | REALITY 回落目标，应与 `--domain` 同站点的 443 端口；默认 `127.0.0.1:443` 仅适用于本机有 TLS 站点的情况 |
| `--endpoint` | 写进客户端链接的服务器地址（IP 或域名），默认等于 `--domain` |
| `--no-tls` | 不创建 TLS 与 Hysteria 2 入站（二者都需要自有证书） |
| `--no-hy2` | 只跳过 Hysteria 2 |

> REALITY 的安全性来自「回落站点真实可用」：未通过认证的探测只会看到所填站点的证书与响应。请勿填写无法访问或 TLS 1.3 不完整的域名。

### 部署后验收

```bash
# 容器应为 healthy
docker ps --filter name=singport-server --format '{{.Names}}\t{{.Status}}'

# 面板可达：未登录访问应返回 200 登录页
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4433/

# 面板设置（口令为 bcrypt，不可逆显示）
docker exec singport-server ./singport-server setting -show

# 纯 REALITY：回落站点证书应与所填 SNI 一致
openssl s_client -connect 203.0.113.10:3389 \
  -servername swdist.apple.com -tls1_3 -alpn h2 </dev/null 2>/dev/null \
  | openssl x509 -noout -subject
```

安全组需放行：`TCP 4433`、`TCP 8443`、`TCP 3389`、`UDP 3389`；ACME 模式另需 `TCP 80`、`TCP 443`。多数云厂商默认只放行 TCP，UDP 规则需单独确认（TUIC / Hysteria2 都走 UDP）。

## 配置参考

### 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `SINGPORT_LOG_LEVEL` | `info` | 面板日志级别：debug / info / warn / error |
| `SINGPORT_DEBUG` | `false` | 开发模式（模板热加载、gin debug） |
| `SINGPORT_TRUST_PROXY` | `false` | 仅在可信反代后开启，否则客户端可伪造 IP 绕过限流 |
| `SINGPORT_COOKIE_SECURE` | `false` | 面板自身终止 TLS 时设为 `true` |
| `SINGPORT_LOGIN_MAX_FAILS` | `5` | 单 IP 失败次数上限 |
| `SINGPORT_LOGIN_WINDOW` | `10m` | 单 IP 计数窗口 |
| `SINGPORT_LOGIN_LOCK` | `15m` | 首次锁定时长（指数递增） |
| `SINGPORT_LOGIN_MAX_LOCK` | `24h` | 最大锁定时长 |
| `SINGPORT_LOGIN_GLOBAL_FAILS` | `100` | 全站失败次数熔断阈值 |
| `SINGPORT_LOGIN_GLOBAL_WINDOW` | `10m` | 全站计数窗口 |
| `SINGPORT_LOGIN_GLOBAL_LOCK` | `15m` | 全站熔断时长 |
| `SINGPORT_HEALTHCHECK_PORT` | `4433` | 容器健康检查端口 |

### 数据目录

| 路径 | 说明 |
| --- | --- |
| `/etc/singport-server/singport-server.db` | 面板数据库（用户、设置、入站、流量） |
| `/etc/singport-server/certs/` | TLS 证书目录（容器内同时只读挂载为 `/certs`） |
| `/etc/singport-server/inbounds.json` | `provision.py` 生成入站时的摘要与链接 |
| `/etc/singport-server/.login_guard.json` | 登录限流状态 |
| `/usr/local/singport-server/bin/config.json` | 面板渲染出的 sing-box 配置（容器内，重建会重新生成） |

面板的「设置 → 内核配置」保存的是 sing-box 配置模板（`coreTemplateConfig`），入站列表由面板自动追加。

## 运维手册

| 任务 | 命令 |
| --- | --- |
| 查看状态 | `cd /opt/singport-server && docker compose ps` |
| 查看日志 | `cd /opt/singport-server && docker compose logs -f singport-server` |
| 重启面板 | `cd /opt/singport-server && docker compose restart` |
| 修改管理员口令 | `docker exec singport-server ./singport-server setting -username admin -password '<新口令>'` |
| 查看面板设置 | `docker exec singport-server ./singport-server setting -show` |
| 修改面板端口 | `docker exec singport-server ./singport-server setting -port 4433`，随后 `docker compose restart` |
| 查看被限流的 IP | `cat /etc/singport-server/.login_guard.json` |
| 立即解锁 | `cd /opt/singport-server && docker compose stop && rm -f /etc/singport-server/.login_guard.json && docker compose start` |
| 备份 | `cd /opt/singport-server && docker compose stop && tar czf ~/singport-$(date +%F).tgz -C /etc singport-server && docker compose start` |
| 迁移到新机 | 安装 Docker → 恢复 `/etc/singport-server` → 将 `compose.yaml` 放入 `/opt/singport-server` → `docker compose up -d` |
| 证书续期 | Caddy 自动续期；`/etc/cron.d/singport-cert-sync` 每日 04:20 同步证书并重启面板 |

**密钥轮换**：设置 → REALITY 密钥，轮换 REALITY 密钥对（单条 / 全部）。轮换成功后 sing-box 自动重启，需到仪表盘或入站列表重新复制链接 / 配置。

**面板只监听回环**：在设置中把监听地址改为 `127.0.0.1`，用 `ssh -L 4433:127.0.0.1:4433 root@<host>` 访问；回环地址不受登录限流影响，是密码锁定后的自救通道。

**旧数据目录迁移**：历史版本使用 `/etc/x-ui`（数据库 `x-ui.db`）。升级到 Singport-server 时把目录内容搬到 `/etc/singport-server`，数据库文件重命名为 `singport-server.db`，并同步更新证书续期脚本里的路径即可（面板首次启动会自动把旧格式配置模板迁移为 sing-box 模板）。

## 构建与发布

```bash
make vet                     # go vet（容器内执行，不污染本机环境）
make image                   # 构建 singport-server:1.0.0，构建时校验内置内核 SHA-256
make image IMAGE=singport-server:dev
make release                 # 产出 dist/：镜像 tar.gz、源码、install.sh、compose.yaml、SHA256SUMS
make clean
```

等价的手工构建与自检：

```bash
docker build --network host -t singport-server:dev .
docker run --rm singport-server:dev ./bin/sing-box version
docker run --rm singport-server:dev ./bin/xray-linux-amd64 -version
```

**内核升级**：服务端内核是 sing-box（镜像内 `bin/sing-box`），需同时修改 `Dockerfile` 中的 `SINGBOX_VERSION` / `SINGBOX_SHA256` 并替换 `vendor/singbox/sing-box-linux-amd64.gz`。该二进制为自定义构建，编译标签需包含官方标签集 + `with_v2ray_api`（否则 `experimental.v2ray_api` 流量统计不可用）：

```bash
TAGS="with_v2ray_api,with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_cloudflared,with_usbip,with_openvpn,with_openconnect,http2legacy,badlinkname,tfogo_checklinkname0"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.12' -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid=" \
  -tags "$TAGS" -o sing-box ./cmd/sing-box
gzip -1 -c sing-box > vendor/singbox/sing-box-linux-amd64.gz
```

`vendor/xray/Xray-linux-64.zip` 仅用于 `deploy/provision.py` 的 x25519 辅助生成；升级时同步修改 `Dockerfile` 的 `XRAY_VERSION` / `XRAY_SHA256`。

**CI**：`.github/workflows/build.yml` 在 push / PR 时构建镜像并输出版本；`.github/workflows/release.yml` 在 `v*` 标签时构建、校验并发布迁移包。

## 客户端兼容性

服务端内核为 **sing-box 1.14.12**，客户端同样用 sing-box 时所有入站都是原生支持：

| 入站类型 | sing-box 客户端 | Xray 客户端 |
| --- | --- | --- |
| VLESS + TLS + Vision | ✅（≥ 1.0） | ✅（≥ 1.8） |
| VLESS + REALITY + Vision | ✅（需 uTLS 指纹，链接带 `fp=chrome`） | ✅（≥ 1.8） |
| VLESS / VMess + TLS + HTTPUpgrade / ws / grpc | ✅ | ✅ |
| Trojan + TLS / REALITY（无 flow） | ✅ | ✅ |
| Shadowsocks / SOCKS / HTTP | ✅ | ✅ |
| Hysteria2（含 salamander obfs） | ✅ | ✅（Xray ≥ 25 服务端也支持） |
| **AnyTLS** | ✅（≥ 1.12） | ❌ |
| **TUIC v5** | ✅ | ❌ |
| **ShadowTLS v3 + 内层 VLESS** | ✅（导出配置含 detour） | ❌ |
| VLESS Encryption（ML-KEM-768） | ❌（内核不支持，已移除） | ❌（内核不支持，已移除） |
| mKCP / QUIC 传输 / Legacy XTLS / Trojan flow / XHTTP | ❌ | ❌ |

说明：

1. **导入方式**：面板卡片「复制客户端链接」输出标准 URI；「复制 sing-box 配置」输出可直接粘贴的 `outbounds`（ShadowTLS 自动生成 vless + shadowtls detour 对）。
2. **自签证书**：链接与导出配置自动带 `insecure=1`；生产环境建议使用 ACME 或真实证书。
3. **流量统计依赖自定义 sing-box**：升级内核时必须带 `with_v2ray_api` 编译，否则每入站流量/配额统计会失效。

## 安全模型与已知限制

- 面板口令使用 bcrypt 存储；登录态为签名 Cookie，不包含凭据；修改口令后会话校验会失效。
- 登录防爆破：单 IP 5 次失败 / 10 分钟锁 15 分钟（指数递增至 24h）；全站 100 次失败熔断 15 分钟；回环地址不受限流。
- 容器以 `cap_drop: ALL`、`no-new-privileges`、`pids_limit`、内存上限运行；内核与面板同容器、host 网络。
- 入站配置在保存前校验 JSON、必填字段、证书文件存在性、端口冲突（含 ShadowTLS 内层端口）。
- 已知限制：
  - ShadowTLS 只有 sing-box 配置导出，没有通用 URI；客户端需支持 detour。
  - Hysteria2 的 `masquerade` 在 sing-box 中支持 `string / file(目录) / proxy(URL)`，与旧版字段语义略有差异。
  - 面板自身默认 HTTP；对外暴露请放在反代 / SSH 隧道 / VPN 后，或配置面板 TLS 证书。
  - `vendor/xray/Xray-linux-64.zip` 仅作辅助工具，不参与运行时流量处理。

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/DEPLOY.md](docs/DEPLOY.md) | 部署形态、目录布局、迁移包、升级与故障排查 |
| [docs/HARDENING.md](docs/HARDENING.md) | 安全加固项、校验规则与内核兼容设计 |
| [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) | 随镜像分发的第三方组件许可说明 |
| [LICENSE](LICENSE) | MIT 许可证全文 |

## 许可证

本项目源码采用 **MIT** 许可证，详见 [LICENSE](LICENSE)。镜像内随附的第三方二进制（sing-box、Xray-core）分别遵循其各自许可证，见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
