package service

import (
	"encoding/json"
	"fmt"
	"strings"

	"x-ui/database/model"
)

// SingBoxExport is a ready-to-use sing-box client configuration generated from
// an inbound. Outbound is the single outbound object (for merging into an
// existing config); Config is a minimal complete sing-box config.
type SingBoxExport struct {
	Outbound map[string]interface{} `json:"outbound"`
	Config   map[string]interface{} `json:"config"`
}

// BuildSingBoxExport converts an inbound into a sing-box outbound. It mirrors
// the server-side checks in clientCompat so an unsupported inbound fails with a
// readable reason instead of producing a config sing-box rejects.
func BuildSingBoxExport(inbound *model.Inbound, host string) (*SingBoxExport, error) {
	settings := &inboundSettings{}
	if strings.TrimSpace(inbound.Settings) != "" {
		if err := json.Unmarshal([]byte(inbound.Settings), settings); err != nil {
			return nil, fmt.Errorf("settings 解析失败")
		}
	}
	ss := &streamSettings{}
	if strings.TrimSpace(inbound.StreamSettings) != "" {
		_ = json.Unmarshal([]byte(inbound.StreamSettings), ss)
	}
	if inbound.Listen != "" && inbound.Listen != "0.0.0.0" && inbound.Listen != "::" {
		host = inbound.Listen
	}
	if host == "" {
		host = "127.0.0.1"
	}

	compat := clientCompat(inbound, settings, ss)
	if !compat.SingBox.Ok {
		return nil, fmt.Errorf("当前配置无法被 sing-box 使用: %s", strings.Join(compat.SingBox.Reasons, "；"))
	}

	protocol := string(inbound.Protocol)
	network := orDefault(ss.Network, "tcp")
	security := orDefault(ss.Security, "none")

	out := map[string]interface{}{
		"tag":         fmt.Sprintf("x-ui-%d", inbound.Id),
		"server":      host,
		"server_port": inbound.Port,
	}

	switch protocol {
	case "vless":
		if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
			return nil, fmt.Errorf("缺少客户端 UUID")
		}
		out["type"] = "vless"
		out["uuid"] = settings.Clients[0].Id
		if settings.Clients[0].Flow != "" {
			out["flow"] = settings.Clients[0].Flow
		}
	case "vmess":
		if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
			return nil, fmt.Errorf("缺少客户端 UUID")
		}
		out["type"] = "vmess"
		out["uuid"] = settings.Clients[0].Id
		out["security"] = "auto"
		out["alter_id"] = settings.Clients[0].AlterId
	case "trojan":
		if len(settings.Clients) == 0 || settings.Clients[0].Password == "" {
			return nil, fmt.Errorf("缺少客户端密码")
		}
		out["type"] = "trojan"
		out["password"] = settings.Clients[0].Password
	case "shadowsocks":
		method, password := settings.Method, settings.Password
		if len(settings.Clients) > 0 && settings.Clients[0].Method != "" {
			method, password = settings.Clients[0].Method, settings.Clients[0].Password
		}
		if method == "" || password == "" {
			return nil, fmt.Errorf("缺少 Shadowsocks 加密方式或密码")
		}
		out["type"] = "shadowsocks"
		out["method"] = method
		out["password"] = password
	case "hysteria2", "hysteria":
		auth := ""
		if len(settings.Clients) > 0 {
			auth = settings.Clients[0].Auth
		}
		if auth == "" && ss.HysteriaSettings != nil {
			auth = ss.HysteriaSettings.Auth
		}
		if auth == "" {
			return nil, fmt.Errorf("缺少 Hysteria2 认证密码")
		}
		out["type"] = "hysteria2"
		out["password"] = auth
	case "socks", "http":
		out["type"] = protocol
		if len(settings.Accounts) > 0 {
			if settings.Accounts[0].User != "" {
				out["username"] = settings.Accounts[0].User
			}
			if settings.Accounts[0].Pass != "" {
				out["password"] = settings.Accounts[0].Pass
			}
		}
	default:
		return nil, fmt.Errorf("sing-box 不支持该协议: %s", protocol)
	}

	// TLS / REALITY
	if security == "tls" || security == "reality" {
		tls := map[string]interface{}{"enabled": true}
		if security == "reality" {
			if ss.RealitySettings == nil || ss.RealitySettings.PrivateKey == "" {
				return nil, fmt.Errorf("REALITY 缺少 privateKey")
			}
			pub, err := x25519PublicKey(ss.RealitySettings.PrivateKey)
			if err != nil {
				return nil, fmt.Errorf("REALITY 公钥推导失败")
			}
			sni := ""
			if len(ss.RealitySettings.ServerNames) > 0 {
				sni = ss.RealitySettings.ServerNames[0]
			}
			tls["server_name"] = sni
			tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": "chrome"}
			reality := map[string]interface{}{"enabled": true, "public_key": pub}
			if len(ss.RealitySettings.ShortIds) > 0 && ss.RealitySettings.ShortIds[0] != "" {
				reality["short_id"] = ss.RealitySettings.ShortIds[0]
			}
			tls["reality"] = reality
		} else if ss.TLSSettings != nil {
			if ss.TLSSettings.ServerName != "" {
				tls["server_name"] = ss.TLSSettings.ServerName
			}
			if len(ss.TLSSettings.ALPN) > 0 {
				tls["alpn"] = ss.TLSSettings.ALPN
			}
			if len(ss.TLSSettings.Certificates) > 0 &&
				certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
				tls["insecure"] = true
			}
		}
		out["tls"] = tls
	}

	// Hysteria2 terminates TLS itself (ALPN h3) and takes no transport block.
	if protocol == "hysteria2" || protocol == "hysteria" {
		tls := map[string]interface{}{"enabled": true}
		if ss.TLSSettings != nil {
			if ss.TLSSettings.ServerName != "" {
				tls["server_name"] = ss.TLSSettings.ServerName
			}
			if len(ss.TLSSettings.ALPN) > 0 {
				tls["alpn"] = ss.TLSSettings.ALPN
			} else {
				tls["alpn"] = []string{"h3"}
			}
			if len(ss.TLSSettings.Certificates) > 0 &&
				certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
				tls["insecure"] = true
			}
		} else {
			tls["alpn"] = []string{"h3"}
		}
		out["tls"] = tls
	} else {
		switch network {
		case "ws":
			transport := map[string]interface{}{"type": "ws", "path": "/"}
			if ss.WSSettings != nil {
				if ss.WSSettings.Path != "" {
					transport["path"] = ss.WSSettings.Path
				}
				if host := ss.wsHost(); host != "" {
					transport["headers"] = map[string]string{"Host": host}
				}
			}
			out["transport"] = transport
		case "grpc":
			transport := map[string]interface{}{"type": "grpc"}
			if ss.GRPCSettings != nil && ss.GRPCSettings.ServiceName != "" {
				transport["service_name"] = ss.GRPCSettings.ServiceName
			}
			out["transport"] = transport
		case "httpupgrade":
			transport := map[string]interface{}{"type": "httpupgrade", "path": "/"}
			if ss.HttpUpgradeSettings != nil {
				if ss.HttpUpgradeSettings.Path != "" {
					transport["path"] = ss.HttpUpgradeSettings.Path
				}
				if ss.HttpUpgradeSettings.Host != "" {
					transport["host"] = ss.HttpUpgradeSettings.Host
				}
			}
			out["transport"] = transport
		}
	}

	config := map[string]interface{}{
		"log": map[string]interface{}{"level": "info"},
		"outbounds": []interface{}{
			out,
			map[string]interface{}{"type": "direct", "tag": "direct"},
		},
	}
	return &SingBoxExport{Outbound: out, Config: config}, nil
}
