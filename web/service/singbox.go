package service

import (
	"encoding/json"
	"fmt"
	"strings"

	"singport-server/database/model"
)

// SingBoxExport is a ready-to-use sing-box client configuration generated from
// an inbound. Outbound is the primary outbound object; Outbounds lists all
// outbounds (ShadowTLS needs a detour pair); Config is a minimal complete
// sing-box config.
type SingBoxExport struct {
	Outbound  map[string]interface{}   `json:"outbound,omitempty"`
	Outbounds []map[string]interface{} `json:"outbounds"`
	Config    map[string]interface{}   `json:"config"`
}

// BuildSingBoxExport converts an inbound into sing-box outbound(s). It mirrors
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
	tag := fmt.Sprintf("singport-%d", inbound.Id)

	var outbounds []map[string]interface{}
	primary := map[string]interface{}{
		"tag":         tag,
		"server":      host,
		"server_port": inbound.Port,
	}

	switch protocol {
	case "vless":
		if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
			return nil, fmt.Errorf("缺少客户端 UUID")
		}
		primary["type"] = "vless"
		primary["uuid"] = settings.Clients[0].Id
		if settings.Clients[0].Flow != "" {
			primary["flow"] = settings.Clients[0].Flow
		}
	case "vmess":
		if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
			return nil, fmt.Errorf("缺少客户端 UUID")
		}
		primary["type"] = "vmess"
		primary["uuid"] = settings.Clients[0].Id
		primary["security"] = "auto"
		if settings.Clients[0].AlterId != 0 {
			primary["alter_id"] = settings.Clients[0].AlterId
		}
	case "trojan":
		if len(settings.Clients) == 0 || settings.Clients[0].Password == "" {
			return nil, fmt.Errorf("缺少客户端密码")
		}
		primary["type"] = "trojan"
		primary["password"] = settings.Clients[0].Password
	case "shadowsocks":
		method, password := settings.Method, settings.Password
		if len(settings.Clients) > 0 && settings.Clients[0].Method != "" {
			method, password = settings.Clients[0].Method, settings.Clients[0].Password
		}
		if method == "" || password == "" {
			return nil, fmt.Errorf("缺少 Shadowsocks 加密方式或密码")
		}
		primary["type"] = "shadowsocks"
		primary["method"] = method
		primary["password"] = password
	case "hysteria2", "hysteria":
		auth := ""
		if len(settings.Clients) > 0 {
			auth = settings.Clients[0].Auth
			if auth == "" {
				auth = settings.Clients[0].Password
			}
		}
		if auth == "" && ss.HysteriaSettings != nil {
			auth = ss.HysteriaSettings.Auth
		}
		if auth == "" {
			return nil, fmt.Errorf("缺少 Hysteria2 认证密码")
		}
		primary["type"] = "hysteria2"
		primary["password"] = auth
		if ss.HysteriaSettings != nil && ss.HysteriaSettings.Obfs != nil && ss.HysteriaSettings.Obfs.Type != "" {
			primary["obfs"] = map[string]interface{}{
				"type":     ss.HysteriaSettings.Obfs.Type,
				"password": ss.HysteriaSettings.Obfs.Password,
			}
		}
	case "anytls":
		if len(settings.Clients) == 0 || settings.Clients[0].Password == "" {
			return nil, fmt.Errorf("缺少 AnyTLS 密码")
		}
		primary["type"] = "anytls"
		primary["password"] = settings.Clients[0].Password
		primary["idle_session_check_interval"] = "30s"
		primary["idle_session_timeout"] = "30s"
		primary["min_idle_session"] = 0
	case "tuic":
		if len(settings.Clients) == 0 {
			return nil, fmt.Errorf("缺少 TUIC 客户端配置")
		}
		uuid := settings.Clients[0].UUID
		if uuid == "" {
			uuid = settings.Clients[0].Id
		}
		if uuid == "" || settings.Clients[0].Password == "" {
			return nil, fmt.Errorf("TUIC 需要 UUID 与密码")
		}
		primary["type"] = "tuic"
		primary["uuid"] = uuid
		primary["password"] = settings.Clients[0].Password
		primary["congestion_control"] = orDefault(settings.CongestionControl, "bbr")
		primary["udp_relay_mode"] = orDefault(settings.UDPRelayMode, "native")
		if settings.ZeroRTTHandshake {
			primary["zero_rtt_handshake"] = true
		}
	case "socks", "http":
		primary["type"] = protocol
		if len(settings.Accounts) > 0 {
			if settings.Accounts[0].User != "" {
				primary["username"] = settings.Accounts[0].User
			}
			if settings.Accounts[0].Pass != "" {
				primary["password"] = settings.Accounts[0].Pass
			}
		}
	case "shadowtls":
		if settings.ShadowTLSPassword == "" || settings.InnerUUID == "" || settings.HandshakeServer == "" {
			return nil, fmt.Errorf("ShadowTLS 缺少密码 / 内层 UUID / 握手站点")
		}
		stTag := tag + "-st"
		primary["type"] = "vless"
		primary["uuid"] = settings.InnerUUID
		primary["detour"] = stTag
		st := map[string]interface{}{
			"type":        "shadowtls",
			"tag":         stTag,
			"server":      host,
			"server_port": inbound.Port,
			"version":     3,
			"password":    settings.ShadowTLSPassword,
			"tls": map[string]interface{}{
				"enabled":     true,
				"server_name": settings.HandshakeServer,
			},
		}
		outbounds = []map[string]interface{}{primary, st}
	default:
		return nil, fmt.Errorf("sing-box 不支持该协议: %s", protocol)
	}

	// TLS / REALITY for stream-based protocols
	if protocol != "shadowtls" {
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
				if protocol == "anytls" {
					tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": "chrome"}
				}
				if len(ss.TLSSettings.Certificates) > 0 &&
					certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
					tls["insecure"] = true
				}
			}
			primary["tls"] = tls
		}

		// Hysteria2 / TUIC terminate TLS themselves and take no transport block.
		if protocol == "hysteria2" || protocol == "hysteria" {
			tls := map[string]interface{}{"enabled": true, "alpn": []string{"h3"}}
			if ss.TLSSettings != nil {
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
			primary["tls"] = tls
		} else if protocol == "tuic" {
			if tls, ok := primary["tls"].(map[string]interface{}); ok {
				if _, ok := tls["alpn"]; !ok {
					tls["alpn"] = []string{"h3"}
				}
			}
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
				primary["transport"] = transport
			case "grpc":
				transport := map[string]interface{}{"type": "grpc"}
				if ss.GRPCSettings != nil && ss.GRPCSettings.ServiceName != "" {
					transport["service_name"] = ss.GRPCSettings.ServiceName
				}
				primary["transport"] = transport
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
				primary["transport"] = transport
			case "http", "h2":
				transport := map[string]interface{}{"type": "http", "path": "/"}
				if ss.HTTPSettings != nil {
					if ss.HTTPSettings.Path != "" {
						transport["path"] = ss.HTTPSettings.Path
					}
					if len(ss.HTTPSettings.Host) > 0 && ss.HTTPSettings.Host[0] != "" {
						transport["host"] = ss.HTTPSettings.Host
					}
				}
				primary["transport"] = transport
			}
		}
	}

	if len(outbounds) == 0 {
		outbounds = []map[string]interface{}{primary}
	}

	configOutbounds := make([]interface{}, 0, len(outbounds)+1)
	for _, o := range outbounds {
		configOutbounds = append(configOutbounds, o)
	}
	configOutbounds = append(configOutbounds, map[string]interface{}{"type": "direct", "tag": "direct"})

	config := map[string]interface{}{
		"log":       map[string]interface{}{"level": "info"},
		"outbounds": configOutbounds,
	}
	return &SingBoxExport{
		Outbound:  primary,
		Outbounds: outbounds,
		Config:    config,
	}, nil
}
