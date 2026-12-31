# Third-Party Notices

Singport-server's own source code is licensed under the MIT License (see
`LICENSE`). The container image and repository bundle the following
third-party binaries, which remain under their own licenses:

## sing-box

- Component: `vendor/singbox/sing-box-linux-amd64.gz` (installed as
  `/usr/local/singport-server/bin/sing-box` in the image)
- Version: 1.14.12 (custom build with `with_v2ray_api` enabled)
- License: GNU General Public License v3.0 (GPL-3.0)
- Source: https://github.com/SagerNet/sing-box
- License text: https://github.com/SagerNet/sing-box/blob/main/LICENSE

## Xray-core (helper binary)

- Component: `vendor/xray/Xray-linux-64.zip` (installed as
  `/usr/local/singport-server/bin/xray-linux-amd64` in the image; used only by
  `deploy/provision.py` for X25519 key generation, not for proxy traffic)
- Version: 26.3.27
- License: Mozilla Public License 2.0 (MPL-2.0)
- Source: https://github.com/XTLS/Xray-core

## Go modules

Go dependencies are listed in `go.mod` / `go.sum` and are distributed under
their respective licenses (MIT, BSD-3-Clause, Apache-2.0, MPL-2.0, etc.).
