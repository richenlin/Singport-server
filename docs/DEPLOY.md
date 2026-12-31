# Singport-server 部署与迁移

本文档补充 README 之外的部署细节：目录布局、编排文件、离线迁移包、证书续期与常见故障。

## 1. 部署形态

| 形态 | 参数 | 说明 |
| --- | --- | --- |
| ACME（推荐） | `--domain p.example.com --email you@example.com` | 部署 Caddy 申请 Let's Encrypt 证书，自动建 TLS 入站与 Hysteria2；80/443 必须空闲 |
| 已有证书 | `--domain p.example.com --cert fullchain.pem --key privkey.pem` | 不部署 Caddy，证书复制到数据目录 |
| 纯 REALITY | `--domain swdist.apple.com --reality-dest swdist.apple.com:443 --endpoint <IP> --no-tls --no-hy2` | 无需证书、IP 直连；`--domain` 仅作 SNI |

`install.sh` 的可调参数：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--panel-port` | `4433` | 面板端口 |
| `--vision-port` | `8443` | VLESS+TLS+Vision 端口 |
| `--hy2-port` | `3389` | Hysteria2 UDP 端口 |
| `--reality-port` | `3389` | REALITY TCP 端口 |
| `--reality-dest` | `127.0.0.1:443` | REALITY 回落目标 |
| `--endpoint` | 同 `--domain` | 写进客户端链接的地址 |
| `--image-tar` / `--caddy-tar` | 空 | 离线导入镜像 |
| `--skip-start` | 关 | 只准备数据不启动 |

环境变量：`SINGPORT_IMAGE`、`SINGPORT_DIR`（默认 `/opt/singport-server`）、`SINGPORT_DATA_DIR`（默认 `/etc/singport-server`）、`SINGPORT_CONTAINER`（默认 `singport-server`）。

## 2. 目录与编排

| 路径 | 内容 |
| --- | --- |
| `/opt/singport-server/compose.yaml` | 运行时编排（`install.sh` 生成） |
| `/etc/singport-server/` | 持久化数据：`singport-server.db`、`certs/`、`inbounds.json`、`.login_guard.json` |
| `/etc/singport-server/certs/` | TLS 证书；容器内同时只读挂载为 `/certs` |
| `/etc/cron.d/singport-cert-sync` | ACME 模式下的证书同步任务（每日 04:20） |
| `/usr/local/singport-server/`（容器内） | `singport-server` 面板、`bin/sing-box` 内核、`bin/xray-linux-amd64` 辅助工具、`bin/config.json` 渲染结果 |

容器特性：`network_mode: host`、`cap_drop: ALL`、`no-new-privileges:true`、`pids_limit: 512`、`mem_limit: 256m`、`restart: unless-stopped`。

## 3. 离线迁移包

```bash
make release
# dist/: singport-server-image.tar.gz / singport-server-src.tar.gz / install.sh / compose.yaml / README.md / SHA256SUMS
```

目标机部署：

```bash
sha256sum -c SHA256SUMS
./install.sh --domain p.example.com --email you@example.com --image-tar singport-server-image.tar.gz
```

## 4. 升级与数据目录迁移

- 面板镜像内包含 `sing-box`（自定义构建，开启 `with_v2ray_api`）与 x25519 辅助工具，升级时替换镜像即可，数据库与证书无需变动。
- 旧版本使用 `/etc/x-ui`（数据库 `x-ui.db`）。迁移步骤：

```bash
cd /opt/singport-server && docker compose stop
mkdir -p /etc/singport-server
cp -a /etc/x-ui/. /etc/singport-server/
mv /etc/singport-server/x-ui.db /etc/singport-server/singport-server.db
# 证书续期脚本（如有）里的 /etc/x-ui 改为 /etc/singport-server
sed -i 's#/etc/x-ui#/etc/singport-server#g' /usr/local/bin/xui-cert-deploy.sh 2>/dev/null || true
docker compose up -d
```

- 面板首次启动时会把旧格式的内核配置模板（含 `api` / `routing` 的 JSON）自动替换为 sing-box 模板（`log` / `outbounds` / `route` / `experimental.v2ray_api`）。
- 旧版本若启用过 VLESS Encryption，打开该入站编辑时会自动关闭 `decryption` 并提示保存。

## 5. 证书续期

- ACME 模式：Caddy 自动续期；`/etc/cron.d/singport-cert-sync` 每天 04:20 比对证书并 `docker restart singport-server`。
- 无域名场景（如 Let's Encrypt IP 证书）：可用 lego 的 `shortlived` profile 通过 HTTP-01 申请，续期后把证书复制到 `/etc/singport-server/certs/` 并重启容器；示例：

```bash
lego run --accept-tos --domains <IP> --http --http.address :80 --profile shortlived \
  --path /root/lego-data --deploy-hook /usr/local/bin/singport-cert-deploy.sh
```

其中 `singport-cert-deploy.sh` 负责把新证书拷贝为 `/etc/singport-server/certs/hy2.crt` / `hy2.key` 并 `docker restart singport-server`。

## 6. 故障排查

| 现象 | 排查 |
| --- | --- |
| 容器启动后立即重启 | `docker logs singport-server`；多为渲染失败（如证书文件不存在、端口冲突），日志会给出入站名与原因 |
| 面板 502 / 无法访问 | `ss -lntp | grep 4433`；确认 compose 中 `SINGPORT_HEALTHCHECK_PORT` 与面板端口一致 |
| 入站连不上 | 对比「复制 sing-box 配置」与实际客户端；确认安全组放行 TCP/UDP；自签证书需 `insecure=1` |
| 流量不统计 | 内核必须为带 `with_v2ray_api` 的 sing-box 构建（`./bin/sing-box version` 的 Tags 应包含它）；确认模板里保留了 `experimental.v2ray_api` |
| 登录被锁 | `cd /opt/singport-server && docker compose stop && rm -f /etc/singport-server/.login_guard.json && docker compose start` |
| 修改面板端口 | `docker exec singport-server ./singport-server setting -port 4433` 后重启容器，并同步 compose 里的 `SINGPORT_HEALTHCHECK_PORT` |

## 7. 端口清单

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 4433 | TCP | 面板 Web（默认） |
| 8443 | TCP | VLESS + TLS + Vision（ACME 模式） |
| 3389 | TCP | VLESS + REALITY + Vision |
| 3389 | UDP | Hysteria 2（可选 obfs） |
| 80 / 443 | TCP | ACME 验证与 Caddy 站点（ACME 模式） |
| 任意 | TCP/UDP | 面板中新建的 AnyTLS / TUIC / ShadowTLS / HTTPUpgrade 等入站 |
