package service

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"x-ui/database"
	"x-ui/database/model"
)

// InboundLink is the panel-friendly view of an inbound plus its client share
// link. It powers the dashboard "inbounds" card and the copy-link action.
type InboundLink struct {
	Id       int            `json:"id"`
	Remark   string         `json:"remark"`
	Protocol string         `json:"protocol"`
	Port     int            `json:"port"`
	Enable   bool           `json:"enable"`
	Network  string         `json:"network"`
	Security string         `json:"security"`
	Features []string       `json:"features"`
	Up       int64          `json:"up"`
	Down     int64          `json:"down"`
	Total    int64          `json:"total"`
	Link     string         `json:"link"`
	Error    string         `json:"error,omitempty"`
	Compat   *InboundCompat `json:"compat,omitempty"`
}

// ClientCompat reports whether a client family can consume an inbound config.
type ClientCompat struct {
	Ok      bool     `json:"ok"`
	Reasons []string `json:"reasons,omitempty"`
}

// InboundCompat is the per-client-family compatibility verdict shown in the UI.
type InboundCompat struct {
	SingBox ClientCompat `json:"singbox"`
	Xray    ClientCompat `json:"xray"`
}

func (c *ClientCompat) add(reason string) {
	c.Reasons = append(c.Reasons, reason)
}

type inboundUser struct {
	Id       string `json:"id"`
	UUID     string `json:"uuid"`
	AlterId  int    `json:"alterId"`
	Email    string `json:"email"`
	Flow     string `json:"flow"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
	Method   string `json:"method"`
}

type inboundAccount struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

type inboundSettings struct {
	Clients           []inboundUser    `json:"clients"`
	Accounts          []inboundAccount `json:"accounts"`
	Auth              string           `json:"auth"`
	Decryption        string           `json:"decryption"`
	Method            string           `json:"method"`
	Password          string           `json:"password"`
	Version           int              `json:"version"`
	Network           string           `json:"network"`
	Address           string           `json:"address"`
	Port              int              `json:"port"`
	CongestionControl string           `json:"congestion_control"`
	AuthTimeout       string           `json:"auth_timeout"`
	ZeroRTTHandshake  bool             `json:"zero_rtt_handshake"`
	UDPRelayMode      string           `json:"udp_relay_mode"`
	ShadowTLSPassword string           `json:"shadowtls_password"`
	InnerUUID         string           `json:"inner_uuid"`
	HandshakeServer   string           `json:"handshake_server"`
	HandshakePort     int              `json:"handshake_port"`
	InnerPort         int              `json:"inner_port"`
}

type inboundTLSSettings struct {
	ServerName   string   `json:"serverName"`
	ALPN         []string `json:"alpn"`
	Certificates []struct {
		CertificateFile string `json:"certificateFile"`
		KeyFile         string `json:"keyFile"`
	} `json:"certificates"`
}

type streamSettings struct {
	Network         string              `json:"network"`
	Security        string              `json:"security"`
	TLSSettings     *inboundTLSSettings `json:"tlsSettings"`
	RealitySettings *struct {
		ServerNames []string `json:"serverNames"`
		PrivateKey  string   `json:"privateKey"`
		ShortIds    []string `json:"shortIds"`
	} `json:"realitySettings"`
	WSSettings *struct {
		Path    string            `json:"path"`
		Host    string            `json:"host"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	GRPCSettings *struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
	KCPSettings *struct {
		Header struct {
			Type string `json:"type"`
		} `json:"header"`
		Seed string `json:"seed"`
	} `json:"kcpSettings"`
	HTTPSettings *struct {
		Host []string `json:"host"`
		Path string   `json:"path"`
	} `json:"httpSettings"`
	HttpUpgradeSettings *struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"httpupgradeSettings"`
	HysteriaSettings *struct {
		Auth string `json:"auth"`
		Obfs *struct {
			Type     string `json:"type"`
			Password string `json:"password"`
		} `json:"obfs"`
	} `json:"hysteriaSettings"`
}

// wsHost returns the Host header of a WebSocket transport. The panel stores it
// in headers.Host (older configs may use a plain host field).
func (ss *streamSettings) wsHost() string {
	if ss == nil || ss.WSSettings == nil {
		return ""
	}
	if ss.WSSettings.Host != "" {
		return ss.WSSettings.Host
	}
	for k, v := range ss.WSSettings.Headers {
		if strings.EqualFold(k, "Host") {
			return v
		}
	}
	return ""
}

func (s *InboundService) GetInboundLinks(host string) ([]*InboundLink, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	if err := db.Model(model.Inbound{}).Order("id").Find(&inbounds).Error; err != nil {
		return nil, err
	}
	links := make([]*InboundLink, 0, len(inbounds))
	for _, inbound := range inbounds {
		links = append(links, buildInboundLink(inbound, host))
	}
	return links, nil
}

func (s *InboundService) GetInboundLink(host string, id int) (*InboundLink, error) {
	db := database.GetDB()
	inbound := &model.Inbound{}
	if err := db.Model(model.Inbound{}).Where("id = ?", id).First(inbound).Error; err != nil {
		return nil, err
	}
	return buildInboundLink(inbound, host), nil
}

func featureList(ss *streamSettings, settings *inboundSettings) []string {
	features := make([]string, 0, 5)
	if ss.Network != "" {
		features = append(features, ss.Network)
	}
	if ss.HysteriaSettings != nil && ss.HysteriaSettings.Obfs != nil && ss.HysteriaSettings.Obfs.Type != "" {
		features = append(features, "obfs")
	}
	switch {
	case ss.Security == "reality":
		features = append(features, "reality")
	case ss.Security == "tls":
		features = append(features, "tls")
	}
	if len(settings.Clients) > 0 && strings.Contains(settings.Clients[0].Flow, "vision") {
		features = append(features, "vision")
	}
	if settings.Decryption != "" && settings.Decryption != "none" {
		features = append(features, "vless-encryption")
	}
	return features
}

func buildInboundLink(inbound *model.Inbound, host string) *InboundLink {
	link := &InboundLink{
		Id:       inbound.Id,
		Remark:   inbound.Remark,
		Protocol: string(inbound.Protocol),
		Port:     inbound.Port,
		Enable:   inbound.Enable,
		Up:       inbound.Up,
		Down:     inbound.Down,
		Total:    inbound.Total,
	}

	settings := &inboundSettings{}
	if inbound.Settings != "" {
		if err := json.Unmarshal([]byte(inbound.Settings), settings); err != nil {
			link.Error = "settings 解析失败"
			return link
		}
	}
	ss := &streamSettings{}
	if inbound.StreamSettings != "" {
		_ = json.Unmarshal([]byte(inbound.StreamSettings), ss)
	}
	link.Network = ss.Network
	link.Security = ss.Security
	link.Features = featureList(ss, settings)
	link.Compat = clientCompat(inbound, settings, ss)

	if inbound.Listen != "" && inbound.Listen != "0.0.0.0" && inbound.Listen != "::" {
		host = inbound.Listen
	}
	if host == "" {
		host = "127.0.0.1"
	}
	address := fmt.Sprintf("%s:%d", host, inbound.Port)

	switch string(inbound.Protocol) {
	case "vless":
		link.Link, link.Error = buildVlessLink(inbound, settings, ss, address)
	case "vmess":
		link.Link, link.Error = buildVmessLink(settings, ss, address, inbound.Remark)
	case "trojan":
		link.Link, link.Error = buildTrojanLink(inbound, settings, ss, address)
	case "shadowsocks":
		method, password := settings.Method, settings.Password
		if len(settings.Clients) > 0 && settings.Clients[0].Method != "" {
			method, password = settings.Clients[0].Method, settings.Clients[0].Password
		}
		if method == "" || password == "" {
			link.Error = "缺少 method/password"
			break
		}
		userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
		link.Link = fmt.Sprintf("ss://%s@%s#%s", userInfo, address, url.QueryEscape(inbound.Remark))
	case "hysteria", "hysteria2":
		auth := ""
		if len(settings.Clients) > 0 {
			auth = settings.Clients[0].Auth
		}
		if auth == "" {
			link.Error = "缺少 hysteria2 认证信息"
			break
		}
		q := url.Values{}
		if ss.TLSSettings != nil && ss.TLSSettings.ServerName != "" {
			q.Set("sni", ss.TLSSettings.ServerName)
		}
		// A self-signed certificate cannot pass client verification, so the
		// share link has to carry insecure=1 or every import fails with
		// "x509: certificate signed by unknown authority".
		insecure := "0"
		if ss.TLSSettings != nil && len(ss.TLSSettings.Certificates) > 0 &&
			certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
			insecure = "1"
		}
		q.Set("insecure", insecure)
		if ss.HysteriaSettings != nil && ss.HysteriaSettings.Obfs != nil && ss.HysteriaSettings.Obfs.Type != "" {
			q.Set("obfs", ss.HysteriaSettings.Obfs.Type)
			q.Set("obfs-password", ss.HysteriaSettings.Obfs.Password)
		}
		link.Link = fmt.Sprintf("hysteria2://%s@%s/?%s#%s", auth, address, q.Encode(),
			url.QueryEscape(inbound.Remark))
	case "anytls":
		link.Link, link.Error = buildAnyTLSLink(inbound, settings, ss, address)
	case "tuic":
		link.Link, link.Error = buildTuicLink(inbound, settings, ss, address)
	case "shadowtls":
		link.Error = "ShadowTLS 入站请使用「复制 sing-box 配置」"
	default:
		link.Error = "该协议不支持生成分享链接"
	}
	return link
}

func buildVlessLink(inbound *model.Inbound, settings *inboundSettings, ss *streamSettings, address string) (string, string) {
	if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
		return "", "缺少客户端 UUID"
	}
	user := settings.Clients[0]
	q := url.Values{}
	q.Set("type", orDefault(ss.Network, "tcp"))
	q.Set("encryption", "none")

	switch ss.Security {
	case "reality":
		if ss.RealitySettings == nil || ss.RealitySettings.PrivateKey == "" {
			return "", "REALITY 缺少 privateKey"
		}
		pub, err := x25519PublicKey(ss.RealitySettings.PrivateKey)
		if err != nil {
			return "", "REALITY 公钥推导失败"
		}
		q.Set("security", "reality")
		q.Set("pbk", pub)
		if len(ss.RealitySettings.ShortIds) > 0 {
			q.Set("sid", ss.RealitySettings.ShortIds[0])
		}
		if len(ss.RealitySettings.ServerNames) > 0 {
			q.Set("sni", ss.RealitySettings.ServerNames[0])
		}
		q.Set("fp", "chrome")
	case "tls":
		q.Set("security", "tls")
		if ss.TLSSettings != nil {
			if ss.TLSSettings.ServerName != "" {
				q.Set("sni", ss.TLSSettings.ServerName)
			}
			if len(ss.TLSSettings.ALPN) > 0 {
				q.Set("alpn", strings.Join(ss.TLSSettings.ALPN, ","))
			}
		}
		q.Set("fp", "chrome")
	default:
		q.Set("security", "none")
	}

	if settings.Decryption != "" && settings.Decryption != "none" {
		enc := vlessEncryptionFor(string(inbound.Protocol))
		if enc == "" {
			return "", "启用了 VLESS Encryption，但面板缺少客户端 encryption 串"
		}
		q.Set("encryption", enc)
	}

	if user.Flow != "" {
		q.Set("flow", user.Flow)
	}
	switch ss.Network {
	case "ws":
		if ss.WSSettings != nil {
			q.Set("path", ss.WSSettings.Path)
			if host := ss.wsHost(); host != "" {
				q.Set("host", host)
			}
		}
	case "grpc":
		if ss.GRPCSettings != nil {
			q.Set("serviceName", ss.GRPCSettings.ServiceName)
		}
	case "httpupgrade":
		path, host := "/", ""
		if ss.HttpUpgradeSettings != nil {
			if ss.HttpUpgradeSettings.Path != "" {
				path = ss.HttpUpgradeSettings.Path
			}
			host = ss.HttpUpgradeSettings.Host
		}
		q.Set("path", path)
		if host != "" {
			q.Set("host", host)
		}
	case "h2", "http":
		if ss.HTTPSettings != nil {
			q.Set("path", ss.HTTPSettings.Path)
			if len(ss.HTTPSettings.Host) > 0 {
				q.Set("host", ss.HTTPSettings.Host[0])
			}
		}
	}

	return fmt.Sprintf("vless://%s@%s?%s#%s", user.Id, address, q.Encode(),
		url.QueryEscape(inbound.Remark)), ""
}

func buildVmessLink(settings *inboundSettings, ss *streamSettings, address string, remark string) (string, string) {
	if len(settings.Clients) == 0 || settings.Clients[0].Id == "" {
		return "", "缺少客户端 UUID"
	}
	user := settings.Clients[0]
	host, port, ok := strings.Cut(address, ":")
	if !ok {
		return "", "地址格式错误"
	}
	cfg := map[string]string{
		"v":    "2",
		"ps":   remark,
		"add":  host,
		"port": port,
		"id":   user.Id,
		"aid":  fmt.Sprintf("%d", user.AlterId),
		"scy":  "auto",
		"net":  orDefault(ss.Network, "tcp"),
		"type": "none",
		"host": "",
		"path": "",
		"tls":  "",
		"sni":  "",
	}
	if ss.Security == "tls" {
		cfg["tls"] = "tls"
		if ss.TLSSettings != nil && ss.TLSSettings.ServerName != "" {
			cfg["sni"] = ss.TLSSettings.ServerName
		}
	}
	switch ss.Network {
	case "ws":
		if ss.WSSettings != nil {
			cfg["path"] = ss.WSSettings.Path
			cfg["host"] = ss.wsHost()
		}
	case "grpc":
		cfg["type"] = "gun"
		if ss.GRPCSettings != nil {
			cfg["path"] = ss.GRPCSettings.ServiceName
		}
	case "httpupgrade":
		cfg["net"] = "httpupgrade"
		if ss.HttpUpgradeSettings != nil {
			cfg["path"] = orDefault(ss.HttpUpgradeSettings.Path, "/")
			cfg["host"] = ss.HttpUpgradeSettings.Host
		}
	case "kcp":
		if ss.KCPSettings != nil {
			cfg["type"] = orDefault(ss.KCPSettings.Header.Type, "none")
			cfg["seed"] = ss.KCPSettings.Seed
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", err.Error()
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(raw), ""
}

// vlessEncryptionFor returns the client side encryption string that pairs with
// the decryption string stored in the inbound settings.
func vlessEncryptionFor(protocol string) string {
	db := database.GetDB()
	if db == nil {
		return ""
	}
	setting := &model.Setting{}
	err := db.Model(model.Setting{}).Where("key = ?", "vlessEncryption").First(setting).Error
	if err != nil {
		return ""
	}
	return setting.Value
}

// x25519PublicKey derives the REALITY public key from the stored private key.
func x25519PublicKey(privateKey string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(privateKey)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid x25519 private key")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// buildTrojanLink renders a trojan:// share link including the transport and
// TLS/REALITY parameters the sing-box client needs.
func buildTrojanLink(inbound *model.Inbound, settings *inboundSettings, ss *streamSettings, address string) (string, string) {
	if len(settings.Clients) == 0 || settings.Clients[0].Password == "" {
		return "", "缺少客户端密码"
	}
	q := url.Values{}
	security := orDefault(ss.Security, "tls")
	q.Set("security", security)
	if ss.TLSSettings != nil && ss.TLSSettings.ServerName != "" {
		q.Set("sni", ss.TLSSettings.ServerName)
	}
	if security == "reality" {
		if ss.RealitySettings == nil || ss.RealitySettings.PrivateKey == "" {
			return "", "REALITY 缺少 privateKey"
		}
		pub, err := x25519PublicKey(ss.RealitySettings.PrivateKey)
		if err != nil {
			return "", "REALITY 公钥推导失败"
		}
		q.Set("pbk", pub)
		if len(ss.RealitySettings.ShortIds) > 0 {
			q.Set("sid", ss.RealitySettings.ShortIds[0])
		}
		if len(ss.RealitySettings.ServerNames) > 0 {
			q.Set("sni", ss.RealitySettings.ServerNames[0])
		}
		q.Set("fp", "chrome")
	} else if security == "tls" {
		if ss.TLSSettings != nil && len(ss.TLSSettings.ALPN) > 0 {
			q.Set("alpn", strings.Join(ss.TLSSettings.ALPN, ","))
		}
		q.Set("fp", "chrome")
	}
	switch ss.Network {
	case "ws":
		q.Set("type", "ws")
		if ss.WSSettings != nil {
			q.Set("path", ss.WSSettings.Path)
			if host := ss.wsHost(); host != "" {
				q.Set("host", host)
			}
		}
	case "grpc":
		q.Set("type", "grpc")
		if ss.GRPCSettings != nil {
			q.Set("serviceName", ss.GRPCSettings.ServiceName)
		}
	case "httpupgrade":
		q.Set("type", "httpupgrade")
		path, host := "/", ""
		if ss.HttpUpgradeSettings != nil {
			if ss.HttpUpgradeSettings.Path != "" {
				path = ss.HttpUpgradeSettings.Path
			}
			host = ss.HttpUpgradeSettings.Host
		}
		q.Set("path", path)
		if host != "" {
			q.Set("host", host)
		}
	default:
		q.Set("type", orDefault(ss.Network, "tcp"))
	}
	return fmt.Sprintf("trojan://%s@%s?%s#%s",
		url.QueryEscape(settings.Clients[0].Password), address, q.Encode(),
		url.QueryEscape(inbound.Remark)), ""
}

// clientCompat computes whether sing-box and Xray clients can consume this
// inbound. Xray 26 removed several legacy transports/features that older panels
// still offer, and sing-box lacks a few Xray-only extensions (VLESS Encryption,
// mKCP, XHTTP, Trojan flow).
func clientCompat(inbound *model.Inbound, settings *inboundSettings, ss *streamSettings) *InboundCompat {
	sb := ClientCompat{Ok: true}
	xr := ClientCompat{Ok: true}

	protocol := string(inbound.Protocol)
	network := orDefault(ss.Network, "tcp")
	security := orDefault(ss.Security, "none")

	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "hysteria", "socks", "http", "anytls", "tuic", "shadowtls":
	case "dokodemo-door":
		sb.add("端口转发入站（dokodemo-door）不是客户端代理协议")
		xr.add("端口转发入站（dokodemo-door）不是客户端代理协议")
	case "mtproto":
		sb.add("sing-box 内核不支持 MTProto")
		xr.add("sing-box 内核不支持 MTProto")
	default:
		sb.add("sing-box 不支持协议 " + protocol)
		xr.add("Xray 不支持协议 " + protocol)
	}
	if protocol == "anytls" || protocol == "tuic" || protocol == "shadowtls" {
		xr.add("Xray 客户端不支持 " + protocol + "（sing-box 原生协议）")
	}

	// Hysteria2 carries its own QUIC transport; AnyTLS/TUIC/ShadowTLS are fixed
	// single-connection protocols, so only v2ray-transport protocols are checked.
	if protocol != "hysteria2" && protocol != "hysteria" &&
		protocol != "anytls" && protocol != "tuic" && protocol != "shadowtls" {
		switch network {
		case "tcp", "ws", "grpc", "httpupgrade", "http", "h2":
		case "kcp":
			sb.add("sing-box 内核不支持 mKCP 传输")
			xr.add("Xray 26 已移除 mKCP 传输")
		case "quic":
			sb.add("sing-box 内核不支持 QUIC 传输，请改用 Hysteria2 / TUIC")
			xr.add("Xray 26 已移除 QUIC 传输")
		case "xhttp":
			sb.add("sing-box 内核不支持 XHTTP 传输")
		default:
			sb.add("sing-box 不支持传输 " + network)
			xr.add("Xray 26 不支持传输 " + network)
		}
	}

	switch security {
	case "none", "tls":
	case "reality":
		if protocol != "vless" && protocol != "trojan" {
			sb.add("sing-box 的 REALITY 仅支持 VLESS / Trojan")
		}
	case "xtls":
		sb.add("sing-box 内核不支持 Legacy XTLS")
		xr.add("Xray 26 已移除 Legacy XTLS")
	default:
		sb.add("sing-box 不支持安全层 " + security)
		xr.add("Xray 26 不支持安全层 " + security)
	}

	if protocol == "vless" {
		if settings.Decryption != "" && settings.Decryption != "none" {
			sb.add("VLESS Encryption 不受 sing-box 内核支持，请关闭")
		}
		if len(settings.Clients) > 0 {
			if flow := settings.Clients[0].Flow; flow != "" && flow != "xtls-rprx-vision" {
				sb.add("sing-box 不支持 flow=" + flow + "（仅支持 xtls-rprx-vision）")
			}
		}
	}
	if protocol == "trojan" && len(settings.Clients) > 0 && settings.Clients[0].Flow != "" {
		msg := "Trojan 不支持 flow（sing-box 与 Xray 26 均已移除）"
		xr.add(msg)
		sb.add(msg)
	}

	sb.Ok = len(sb.Reasons) == 0
	xr.Ok = len(xr.Reasons) == 0
	return &InboundCompat{SingBox: sb, Xray: xr}
}

// buildAnyTLSLink renders an anytls:// share link (password + TLS + SNI).
func buildAnyTLSLink(inbound *model.Inbound, settings *inboundSettings, ss *streamSettings, address string) (string, string) {
	if len(settings.Clients) == 0 || settings.Clients[0].Password == "" {
		return "", "缺少客户端密码"
	}
	q := url.Values{}
	if ss.TLSSettings != nil && ss.TLSSettings.ServerName != "" {
		q.Set("sni", ss.TLSSettings.ServerName)
	}
	insecure := "0"
	if ss.TLSSettings != nil && len(ss.TLSSettings.Certificates) > 0 &&
		certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
		insecure = "1"
	}
	q.Set("insecure", insecure)
	q.Set("fp", "chrome")
	return fmt.Sprintf("anytls://%s@%s/?%s#%s", url.QueryEscape(settings.Clients[0].Password), address,
		q.Encode(), url.QueryEscape(inbound.Remark)), ""
}

// buildTuicLink renders a TUIC v5 share link (uuid:password + TLS + QUIC).
func buildTuicLink(inbound *model.Inbound, settings *inboundSettings, ss *streamSettings, address string) (string, string) {
	if len(settings.Clients) == 0 {
		return "", "缺少客户端配置"
	}
	client := settings.Clients[0]
	uuid := client.UUID
	if uuid == "" {
		uuid = client.Id
	}
	if uuid == "" || client.Password == "" {
		return "", "TUIC 需要 UUID 与密码"
	}
	q := url.Values{}
	q.Set("congestion_control", orDefault(settings.CongestionControl, "bbr"))
	q.Set("udp_relay_mode", orDefault(settings.UDPRelayMode, "native"))
	alpn := "h3"
	if ss.TLSSettings != nil {
		if ss.TLSSettings.ServerName != "" {
			q.Set("sni", ss.TLSSettings.ServerName)
		}
		if len(ss.TLSSettings.ALPN) > 0 && ss.TLSSettings.ALPN[0] != "" {
			alpn = strings.Join(ss.TLSSettings.ALPN, ",")
		}
	}
	q.Set("alpn", alpn)
	insecure := "0"
	if ss.TLSSettings != nil && len(ss.TLSSettings.Certificates) > 0 &&
		certFileSelfSigned(ss.TLSSettings.Certificates[0].CertificateFile) {
		insecure = "1"
	}
	q.Set("insecure", insecure)
	return fmt.Sprintf("tuic://%s:%s@%s/?%s#%s", url.QueryEscape(uuid), url.QueryEscape(client.Password),
		address, q.Encode(), url.QueryEscape(inbound.Remark)), ""
}
