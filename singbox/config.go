package singbox

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"singport-server/database/model"
)

// DefaultTemplate is the built-in sing-box configuration template. A copy is
// also embedded as web/service/config.json and stored in the settings table
// (row "coreTemplateConfig", kept for compatibility with older versions).
const DefaultTemplate = `{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "final": "direct"
  },
  "experimental": {
    "v2ray_api": {
      "listen": "127.0.0.1:62789",
      "stats": {
        "enabled": true
      }
    }
  }
}`

// Config is a rendered sing-box configuration.
type Config struct {
	Raw map[string]interface{}
}

// Equals compares two configurations by their canonical JSON representation.
func (c *Config) Equals(other *Config) bool {
	if c == nil || other == nil {
		return false
	}
	a, err := json.Marshal(c.Raw)
	if err != nil {
		return false
	}
	b, err := json.Marshal(other.Raw)
	if err != nil {
		return false
	}
	return string(a) == string(b)
}

// IsLegacyTemplate reports whether a stored template uses the legacy core
// format (contains "api"/"routing" sections or legacy-style inbounds) and must
// be replaced by the sing-box template.
func IsLegacyTemplate(raw string) bool {
	m := map[string]interface{}{}
	if strings.TrimSpace(raw) == "" || json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		return true
	}
	if _, ok := m["api"]; ok {
		return true
	}
	if _, ok := m["routing"]; ok {
		return true
	}
	outs, ok := m["outbounds"].([]interface{})
	if !ok || len(outs) == 0 {
		return true
	}
	for _, o := range outs {
		if om, ok := o.(map[string]interface{}); ok {
			if _, ok := om["type"]; ok {
				return false
			}
		}
	}
	return true
}

// Render builds the sing-box configuration from the template and the enabled
// inbounds stored in the panel database.
func Render(templateRaw string, inbounds []*model.Inbound) (*Config, error) {
	if strings.TrimSpace(templateRaw) == "" || IsLegacyTemplate(templateRaw) {
		templateRaw = DefaultTemplate
	}
	cfg := map[string]interface{}{}
	if err := json.Unmarshal([]byte(templateRaw), &cfg); err != nil {
		return nil, fmt.Errorf("配置模板不是合法 JSON: %v", err)
	}
	if cfg == nil {
		cfg = map[string]interface{}{}
	}

	rendered := make([]interface{}, 0, len(inbounds))
	statsTags := make([]string, 0, len(inbounds))
	sniffTags := make([]string, 0, len(inbounds))
	seen := map[string]bool{}
	for _, inbound := range inbounds {
		if inbound == nil || !inbound.Enable {
			continue
		}
		items, statTag, sniff, err := renderInbound(inbound)
		if err != nil {
			return nil, fmt.Errorf("入站「%s」(%d) 渲染失败: %v", inbound.Remark, inbound.Port, err)
		}
		for _, item := range items {
			rendered = append(rendered, item)
		}
		if statTag != "" && !seen[statTag] {
			seen[statTag] = true
			statsTags = append(statsTags, statTag)
			if sniff {
				sniffTags = append(sniffTags, statTag)
			}
		}
	}
	cfg["inbounds"] = rendered

	// outbounds
	if outs, _ := cfg["outbounds"].([]interface{}); len(outs) == 0 {
		cfg["outbounds"] = []interface{}{
			map[string]interface{}{"type": "direct", "tag": "direct"},
		}
	}

	// route: default direct + sniff rules for inbounds that enable sniffing
	route := ensureMap(cfg, "route")
	if _, ok := route["final"]; !ok {
		route["final"] = "direct"
	}
	if len(sniffTags) > 0 {
		existing, _ := route["rules"].([]interface{})
		rules := make([]interface{}, 0, len(sniffTags)+len(existing))
		for _, tag := range sniffTags {
			rules = append(rules, map[string]interface{}{
				"action":  "sniff",
				"inbound": []string{tag},
			})
		}
		rules = append(rules, existing...)
		route["rules"] = rules
	}

	// experimental.v2ray_api: per-inbound traffic counters (v2ray stats gRPC)
	exp := ensureMap(cfg, "experimental")
	api := ensureMap(exp, "v2ray_api")
	if _, ok := api["listen"]; !ok {
		api["listen"] = "127.0.0.1:62789"
	}
	stats := ensureMap(api, "stats")
	stats["enabled"] = true
	stats["inbounds"] = statsTags

	return &Config{Raw: cfg}, nil
}

func ensureMap(m map[string]interface{}, key string) map[string]interface{} {
	if v, ok := m[key].(map[string]interface{}); ok && v != nil {
		return v
	}
	v := make(map[string]interface{})
	m[key] = v
	return v
}

// --- inbound payload decoding (panel stores legacy-style settings/streamSettings) ---

type clientDoc struct {
	ID       string `json:"id"`
	UUID     string `json:"uuid"`
	AlterID  int    `json:"alterId"`
	Email    string `json:"email"`
	Flow     string `json:"flow"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
	Method   string `json:"method"`
}

type accountDoc struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

type settingsDoc struct {
	Clients           []clientDoc  `json:"clients"`
	Accounts          []accountDoc `json:"accounts"`
	Auth              string       `json:"auth"`
	Decryption        string       `json:"decryption"`
	Method            string       `json:"method"`
	Password          string       `json:"password"`
	Version           int          `json:"version"`
	Address           string       `json:"address"`
	Port              int          `json:"port"`
	Network           string       `json:"network"`
	CongestionControl string       `json:"congestion_control"`
	AuthTimeout       string       `json:"auth_timeout"`
	ZeroRTTHandshake  bool         `json:"zero_rtt_handshake"`
	UDPRelayMode      string       `json:"udp_relay_mode"`
	// ShadowTLS (inner VLESS + ShadowTLS v3 wrapper)
	ShadowTLSPassword string `json:"shadowtls_password"`
	InnerUUID         string `json:"inner_uuid"`
	HandshakeServer   string `json:"handshake_server"`
	HandshakePort     int    `json:"handshake_port"`
	InnerPort         int    `json:"inner_port"`
}

type certDoc struct {
	CertificateFile string   `json:"certificateFile"`
	KeyFile         string   `json:"keyFile"`
	Certificate     []string `json:"certificate"`
	Key             []string `json:"key"`
}

type tlsDoc struct {
	ServerName   string    `json:"serverName"`
	ALPN         []string  `json:"alpn"`
	Certificates []certDoc `json:"certificates"`
}

type realityDoc struct {
	Dest        string   `json:"dest"`
	ServerNames []string `json:"serverNames"`
	PrivateKey  string   `json:"privateKey"`
	ShortIds    []string `json:"shortIds"`
}

type wsDoc struct {
	Path    string            `json:"path"`
	Host    string            `json:"host"`
	Headers map[string]string `json:"headers"`
}

type grpcDoc struct {
	ServiceName string `json:"serviceName"`
}

type httpUpgradeDoc struct {
	Path string `json:"path"`
	Host string `json:"host"`
}

type httpDoc struct {
	Path string   `json:"path"`
	Host []string `json:"host"`
}

type hysteriaDoc struct {
	Version        int    `json:"version"`
	Auth           string `json:"auth"`
	UDPIdleTimeout int    `json:"udpIdleTimeout"`
	Obfs           *struct {
		Type     string `json:"type"`
		Password string `json:"password"`
	} `json:"obfs"`
	Masquerade *struct {
		Type       string `json:"type"`
		StatusCode int    `json:"statusCode"`
		Content    string `json:"content"`
		URL        string `json:"url"`
		File       string `json:"file"`
	} `json:"masquerade"`
}

type streamDoc struct {
	Network             string          `json:"network"`
	Security            string          `json:"security"`
	TLSSettings         *tlsDoc         `json:"tlsSettings"`
	RealitySettings     *realityDoc     `json:"realitySettings"`
	WSSettings          *wsDoc          `json:"wsSettings"`
	GRPCSettings        *grpcDoc        `json:"grpcSettings"`
	HTTPUpgradeSettings *httpUpgradeDoc `json:"httpupgradeSettings"`
	HTTPSettings        *httpDoc        `json:"httpSettings"`
	HysteriaSettings    *hysteriaDoc    `json:"hysteriaSettings"`
}

type sniffDoc struct {
	Enabled bool `json:"enabled"`
}

func listenAddr(listen string) string {
	listen = strings.TrimSpace(listen)
	if listen == "" || listen == "0.0.0.0" || listen == "::" {
		return "::"
	}
	return listen
}

func inboundShell(typ, tag, listen string, port int) map[string]interface{} {
	return map[string]interface{}{
		"type":        typ,
		"tag":         tag,
		"listen":      listen,
		"listen_port": port,
	}
}

// renderInbound converts one panel inbound into one or two sing-box inbounds.
// statTag is the inbound tag whose traffic counters belong to the panel row;
// sniff reports whether the sniff route action should be enabled for it.
func renderInbound(in *model.Inbound) (items []map[string]interface{}, statTag string, sniff bool, err error) {
	settings := settingsDoc{}
	if strings.TrimSpace(in.Settings) != "" {
		if err := json.Unmarshal([]byte(in.Settings), &settings); err != nil {
			return nil, "", false, fmt.Errorf("settings 解析失败: %v", err)
		}
	}
	ss := streamDoc{}
	if strings.TrimSpace(in.StreamSettings) != "" {
		if err := json.Unmarshal([]byte(in.StreamSettings), &ss); err != nil {
			return nil, "", false, fmt.Errorf("streamSettings 解析失败: %v", err)
		}
	}
	sniffing := sniffDoc{}
	if strings.TrimSpace(in.Sniffing) != "" {
		_ = json.Unmarshal([]byte(in.Sniffing), &sniffing)
	}
	listen := listenAddr(in.Listen)
	network := ss.Network
	if network == "" {
		network = "tcp"
	}
	protocol := string(in.Protocol)

	switch protocol {
	case "vless":
		obj := inboundShell("vless", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			u := map[string]interface{}{"uuid": c.ID}
			if c.Flow != "" {
				u["flow"] = c.Flow
			}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("缺少客户端 UUID")
		}
		obj["users"] = users
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls != nil {
			obj["tls"] = tls
		}
		if tr := buildTransport(&ss, network); tr != nil {
			obj["transport"] = tr
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "vmess":
		obj := inboundShell("vmess", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			u := map[string]interface{}{"uuid": c.ID}
			if c.AlterID != 0 {
				u["alterId"] = c.AlterID
			}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("缺少客户端 UUID")
		}
		obj["users"] = users
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls != nil {
			obj["tls"] = tls
		}
		if tr := buildTransport(&ss, network); tr != nil {
			obj["transport"] = tr
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "trojan":
		obj := inboundShell("trojan", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			if c.Password == "" {
				continue
			}
			u := map[string]interface{}{"password": c.Password}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("缺少客户端密码")
		}
		obj["users"] = users
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls == nil {
			return nil, "", false, fmt.Errorf("Trojan 需要 TLS 或 REALITY")
		}
		obj["tls"] = tls
		if tr := buildTransport(&ss, network); tr != nil {
			obj["transport"] = tr
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "shadowsocks":
		obj := inboundShell("shadowsocks", in.Tag, listen, in.Port)
		method, password := settings.Method, settings.Password
		if len(settings.Clients) > 0 && settings.Clients[0].Method != "" {
			method, password = settings.Clients[0].Method, settings.Clients[0].Password
		}
		if method == "" || password == "" {
			return nil, "", false, fmt.Errorf("缺少加密方式或密码")
		}
		obj["method"] = method
		obj["password"] = password
		if settings.Network != "" {
			obj["network"] = settings.Network
		} else {
			obj["network"] = "tcp,udp"
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "socks", "http":
		obj := inboundShell(protocol, in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Accounts))
		for _, a := range settings.Accounts {
			if a.User == "" && a.Pass == "" {
				continue
			}
			u := map[string]interface{}{"username": a.User}
			if a.Pass != "" {
				u["password"] = a.Pass
			}
			users = append(users, u)
		}
		if len(users) > 0 {
			obj["users"] = users
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "dokodemo-door":
		obj := inboundShell("direct", in.Tag, listen, in.Port)
		if settings.Address != "" {
			obj["override_address"] = settings.Address
		}
		if settings.Port != 0 {
			obj["override_port"] = settings.Port
		}
		if settings.Network != "" {
			obj["network"] = settings.Network
		}
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "hysteria2", "hysteria":
		obj := inboundShell("hysteria2", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			auth := c.Auth
			if auth == "" {
				auth = c.Password
			}
			if auth == "" {
				continue
			}
			u := map[string]interface{}{"password": auth}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 && ss.HysteriaSettings != nil && ss.HysteriaSettings.Auth != "" {
			users = append(users, map[string]interface{}{"password": ss.HysteriaSettings.Auth})
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("缺少认证密码")
		}
		obj["users"] = users
		obj["ignore_client_bandwidth"] = true
		if hs := ss.HysteriaSettings; hs != nil {
			if hs.Obfs != nil && hs.Obfs.Type != "" {
				obj["obfs"] = map[string]interface{}{
					"type":     hs.Obfs.Type,
					"password": hs.Obfs.Password,
				}
			}
			if m := hs.Masquerade; m != nil {
				masq := map[string]interface{}{}
				switch m.Type {
				case "file":
					masq["type"] = "file"
					masq["directory"] = m.File
				case "url", "proxy":
					masq["type"] = "proxy"
					masq["url"] = m.URL
				default:
					masq["type"] = "string"
					masq["content"] = m.Content
					if m.StatusCode != 0 {
						masq["status_code"] = m.StatusCode
					}
				}
				obj["masquerade"] = masq
			}
		}
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls == nil {
			tls = map[string]interface{}{"enabled": true}
		}
		if _, ok := tls["alpn"]; !ok {
			tls["alpn"] = []string{"h3"}
		}
		obj["tls"] = tls
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "anytls":
		obj := inboundShell("anytls", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			if c.Password == "" {
				continue
			}
			u := map[string]interface{}{"password": c.Password}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("AnyTLS 需要客户端密码")
		}
		obj["users"] = users
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls == nil {
			return nil, "", false, fmt.Errorf("AnyTLS 需要 TLS 证书")
		}
		obj["tls"] = tls
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "tuic":
		obj := inboundShell("tuic", in.Tag, listen, in.Port)
		users := make([]interface{}, 0, len(settings.Clients))
		for _, c := range settings.Clients {
			uuid := c.UUID
			if uuid == "" {
				uuid = c.ID
			}
			if uuid == "" || c.Password == "" {
				continue
			}
			u := map[string]interface{}{"uuid": uuid, "password": c.Password}
			if c.Email != "" {
				u["name"] = c.Email
			}
			users = append(users, u)
		}
		if len(users) == 0 {
			return nil, "", false, fmt.Errorf("TUIC 需要客户端 UUID 与密码")
		}
		obj["users"] = users
		obj["congestion_control"] = orDefault(settings.CongestionControl, "bbr")
		obj["auth_timeout"] = orDefault(settings.AuthTimeout, "3s")
		if settings.ZeroRTTHandshake {
			obj["zero_rtt_handshake"] = true
		}
		tls, err := buildTLS(&ss)
		if err != nil {
			return nil, "", false, err
		}
		if tls == nil {
			return nil, "", false, fmt.Errorf("TUIC 需要 TLS 证书")
		}
		if _, ok := tls["alpn"]; !ok {
			tls["alpn"] = []string{"h3"}
		}
		obj["tls"] = tls
		return []map[string]interface{}{obj}, in.Tag, sniffing.Enabled, nil

	case "shadowtls":
		if settings.ShadowTLSPassword == "" {
			return nil, "", false, fmt.Errorf("ShadowTLS 需要密码")
		}
		if settings.InnerUUID == "" {
			return nil, "", false, fmt.Errorf("ShadowTLS 需要内层 VLESS UUID")
		}
		if settings.HandshakeServer == "" {
			return nil, "", false, fmt.Errorf("ShadowTLS 需要伪装握手站点")
		}
		hsPort := settings.HandshakePort
		if hsPort == 0 {
			hsPort = 443
		}
		innerPort := settings.InnerPort
		if innerPort == 0 {
			return nil, "", false, fmt.Errorf("ShadowTLS 缺少内层监听端口")
		}
		if innerPort == in.Port {
			return nil, "", false, fmt.Errorf("ShadowTLS 内层端口不能与外层端口相同")
		}
		// Inner VLESS inbound keeps the panel tag so traffic counters and
		// per-inbound quotas keep working; the ShadowTLS wrapper detours to it.
		inner := map[string]interface{}{
			"type":        "vless",
			"tag":         in.Tag,
			"listen":      "127.0.0.1",
			"listen_port": innerPort,
			"users":       []interface{}{map[string]interface{}{"uuid": settings.InnerUUID}},
		}
		wrapper := inboundShell("shadowtls", in.Tag+"-st", listen, in.Port)
		wrapper["version"] = 3
		wrapper["users"] = []interface{}{map[string]interface{}{"password": settings.ShadowTLSPassword}}
		wrapper["handshake"] = map[string]interface{}{
			"server":      settings.HandshakeServer,
			"server_port": hsPort,
		}
		wrapper["detour"] = in.Tag
		return []map[string]interface{}{inner, wrapper}, in.Tag, sniffing.Enabled, nil
	}
	return nil, "", false, fmt.Errorf("sing-box 内核不支持协议 %s", protocol)
}

func buildTLS(ss *streamDoc) (map[string]interface{}, error) {
	security := ss.Security
	if security == "" {
		security = "none"
	}
	switch security {
	case "none":
		return nil, nil
	case "tls":
		tls := map[string]interface{}{"enabled": true}
		if ss.TLSSettings != nil {
			if ss.TLSSettings.ServerName != "" {
				tls["server_name"] = ss.TLSSettings.ServerName
			}
			if len(ss.TLSSettings.ALPN) > 0 {
				tls["alpn"] = ss.TLSSettings.ALPN
			}
			if len(ss.TLSSettings.Certificates) > 0 {
				c := ss.TLSSettings.Certificates[0]
				switch {
				case c.CertificateFile != "" && c.KeyFile != "":
					tls["certificate_path"] = migrateLegacyCertPath(c.CertificateFile)
					tls["key_path"] = migrateLegacyCertPath(c.KeyFile)
				case len(c.Certificate) > 0 && len(c.Key) > 0:
					tls["certificate"] = c.Certificate
					tls["key"] = c.Key
				}
			}
		}
		return tls, nil
	case "reality":
		rs := ss.RealitySettings
		if rs == nil || rs.PrivateKey == "" {
			return nil, fmt.Errorf("REALITY 缺少 privateKey")
		}
		host, port := splitHostPort(rs.Dest, 443)
		if host == "" {
			host = "127.0.0.1"
		}
		sni := host
		if len(rs.ServerNames) > 0 && rs.ServerNames[0] != "" {
			sni = rs.ServerNames[0]
		}
		reality := map[string]interface{}{
			"enabled": true,
			"handshake": map[string]interface{}{
				"server":      host,
				"server_port": port,
			},
			"private_key": rs.PrivateKey,
		}
		if len(rs.ShortIds) > 0 {
			reality["short_id"] = rs.ShortIds
		}
		return map[string]interface{}{
			"enabled":     true,
			"server_name": sni,
			"reality":     reality,
		}, nil
	default:
		return nil, fmt.Errorf("sing-box 内核不支持安全层 %s", security)
	}
}

func buildTransport(ss *streamDoc, network string) map[string]interface{} {
	switch network {
	case "ws":
		tr := map[string]interface{}{"type": "ws", "path": "/"}
		if ss.WSSettings != nil {
			if ss.WSSettings.Path != "" {
				tr["path"] = ss.WSSettings.Path
			}
			host := ss.WSSettings.Host
			if host == "" {
				for k, v := range ss.WSSettings.Headers {
					if strings.EqualFold(k, "Host") {
						host = v
						break
					}
				}
			}
			if host != "" {
				tr["headers"] = map[string]string{"Host": host}
			}
		}
		return tr
	case "grpc":
		tr := map[string]interface{}{"type": "grpc"}
		if ss.GRPCSettings != nil && ss.GRPCSettings.ServiceName != "" {
			tr["service_name"] = ss.GRPCSettings.ServiceName
		}
		return tr
	case "httpupgrade":
		tr := map[string]interface{}{"type": "httpupgrade", "path": "/"}
		if ss.HTTPUpgradeSettings != nil {
			if ss.HTTPUpgradeSettings.Path != "" {
				tr["path"] = ss.HTTPUpgradeSettings.Path
			}
			if ss.HTTPUpgradeSettings.Host != "" {
				tr["host"] = ss.HTTPUpgradeSettings.Host
			}
		}
		return tr
	case "http", "h2":
		tr := map[string]interface{}{"type": "http", "path": "/"}
		if ss.HTTPSettings != nil {
			if ss.HTTPSettings.Path != "" {
				tr["path"] = ss.HTTPSettings.Path
			}
			if len(ss.HTTPSettings.Host) > 0 && ss.HTTPSettings.Host[0] != "" {
				tr["host"] = ss.HTTPSettings.Host
			}
		}
		return tr
	}
	return nil
}

func splitHostPort(addr string, defaultPort int) (string, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", defaultPort
	}
	host, portStr, err := splitAddr(addr)
	if err != nil {
		return addr, defaultPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		port = defaultPort
	}
	return host, port
}

func splitAddr(addr string) (string, string, error) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr, "", fmt.Errorf("no port")
	}
	return strings.Trim(addr[:idx], "[]"), addr[idx+1:], nil
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// migrateLegacyCertPath rewrites certificate paths stored by older versions
// (/etc/x-ui/certs/...) to the current data directory when the legacy path no
// longer exists inside the container.
func migrateLegacyCertPath(path string) string {
	const legacy = "/etc/x-ui/"
	const current = "/etc/singport-server/"
	if !strings.HasPrefix(path, legacy) {
		return path
	}
	if _, err := os.Stat(path); err == nil {
		return path
	}
	rewritten := current + strings.TrimPrefix(path, legacy)
	if _, err := os.Stat(rewritten); err == nil {
		return rewritten
	}
	return path
}
