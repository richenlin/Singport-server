package service

import (
	"encoding/json"
	"fmt"
	"os"
	"singport-server/database"
	"singport-server/database/model"
	"singport-server/singbox"
	"singport-server/util/common"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

type InboundService struct {
}

// ResetTraffic zeroes the up/down counters of an inbound.
func (s *InboundService) ResetTraffic(id int) error {
	db := database.GetDB()
	return db.Model(model.Inbound{}).Where("id = ?", id).
		Updates(map[string]interface{}{"up": 0, "down": 0}).Error
}

func (s *InboundService) GetInbounds(userId int) ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Where("user_id = ?", userId).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	return inbounds, nil
}

func (s *InboundService) GetAllInbounds() ([]*model.Inbound, error) {
	db := database.GetDB()
	var inbounds []*model.Inbound
	err := db.Model(model.Inbound{}).Find(&inbounds).Error
	if err != nil && err != gorm.ErrRecordNotFound {
		return nil, err
	}
	return inbounds, nil
}

// NextTag returns a unique tag for an inbound on the given port. TCP and UDP
// may legitimately share a port number, so a plain "inbound-<port>" is not
// unique enough.
func (s *InboundService) NextTag(port int) string {
	db := database.GetDB()
	base := fmt.Sprintf("inbound-%d", port)
	tag := base
	for i := 2; i < 100; i++ {
		var count int64
		_ = db.Model(model.Inbound{}).Where("tag = ?", tag).Count(&count).Error
		if count == 0 {
			return tag
		}
		tag = fmt.Sprintf("%s-%d", base, i)
	}
	return fmt.Sprintf("%s-%d", base, time.Now().Unix())
}

// isUdpInbound reports whether an inbound occupies an UDP port.
func isUdpInbound(protocol string, streamSettings string) bool {
	if protocol == "hysteria" || protocol == "hysteria2" || protocol == "tuic" {
		return true
	}
	stream := struct {
		Network string `json:"network"`
	}{}
	_ = json.Unmarshal([]byte(streamSettings), &stream)
	switch stream.Network {
	case "kcp", "quic", "hysteria":
		return true
	}
	return false
}

// checkPortExist reports a conflict only when the same port is already used by
// an inbound of the same socket type (TCP vs UDP), so that e.g. TCP 3389 and
// UDP 3389 can coexist.
func (s *InboundService) checkPortExist(port int, protocol string, streamSettings string, ignoreId int) (bool, error) {
	db := database.GetDB()
	inbounds := make([]*model.Inbound, 0)
	query := db.Model(model.Inbound{}).Where("port = ?", port)
	if ignoreId > 0 {
		query = query.Where("id != ?", ignoreId)
	}
	if err := query.Find(&inbounds).Error; err != nil {
		return false, err
	}
	udp := isUdpInbound(protocol, streamSettings)
	for _, inbound := range inbounds {
		if isUdpInbound(string(inbound.Protocol), inbound.StreamSettings) == udp {
			return true, nil
		}
	}
	return false, nil
}

// ensureJSONMap unmarshals raw into a map, returning an empty map when the
// input is empty or not an object.
func ensureJSONMap(raw string) map[string]interface{} {
	m := make(map[string]interface{})
	if strings.TrimSpace(raw) == "" {
		return m
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m == nil {
		return make(map[string]interface{})
	}
	return m
}

// childMap returns m[key] as a JSON object, creating it when missing.
func childMap(m map[string]interface{}, key string) map[string]interface{} {
	if v, ok := m[key].(map[string]interface{}); ok && v != nil {
		return v
	}
	v := make(map[string]interface{})
	m[key] = v
	return v
}

// normalizeInbound fills in the defaults that the panel form relies on and
// keeps duplicated fields in sync, so a half-filled payload still produces a
// config that the kernel accepts. It never overwrites values the operator set.
func normalizeInbound(inbound *model.Inbound) {
	protocol := string(inbound.Protocol)
	settings := ensureJSONMap(inbound.Settings)
	stream := ensureJSONMap(inbound.StreamSettings)
	changed := false

	switch protocol {
	case "hysteria2", "hysteria":
		// Hysteria2 keeps the auth password in two places: settings.clients[0].auth
		// (per-user) and streamSettings.hysteriaSettings.auth (server side). The
		// old form only wrote the first one, which made the kernel reject the config.
		auth := ""
		clients, _ := settings["clients"].([]interface{})
		if len(clients) > 0 {
			if client, ok := clients[0].(map[string]interface{}); ok {
				auth, _ = client["auth"].(string)
				if email, _ := client["email"].(string); strings.TrimSpace(email) == "" {
					client["email"] = "h2"
					changed = true
				}
			}
		}
		if _, ok := settings["version"]; !ok {
			settings["version"] = 2
			changed = true
		}
		if stream["network"] != "hysteria" {
			stream["network"] = "hysteria"
			changed = true
		}
		if stream["security"] != "tls" {
			stream["security"] = "tls"
			changed = true
		}
		tlsSettings := childMap(stream, "tlsSettings")
		if alpn, _ := tlsSettings["alpn"].([]interface{}); len(alpn) == 0 {
			tlsSettings["alpn"] = []string{"h3"}
			changed = true
		}
		hysteriaSettings := childMap(stream, "hysteriaSettings")
		if _, ok := hysteriaSettings["version"]; !ok {
			hysteriaSettings["version"] = 2
			changed = true
		}
		if _, ok := hysteriaSettings["udpIdleTimeout"]; !ok {
			hysteriaSettings["udpIdleTimeout"] = 60
			changed = true
		}
		if auth != "" && hysteriaSettings["auth"] != auth {
			hysteriaSettings["auth"] = auth
			changed = true
		}
		if _, ok := hysteriaSettings["masquerade"]; !ok {
			hysteriaSettings["masquerade"] = map[string]interface{}{
				"type":       "string",
				"statusCode": 200,
				"content":    "<!doctype html><html><body>It works!</body></html>",
			}
			changed = true
		}
	case "vless", "trojan":
		// REALITY only works on raw TCP; silently fix a non-tcp selection.
		if security, _ := stream["security"].(string); security == "reality" {
			if network, _ := stream["network"].(string); network != "tcp" {
				stream["network"] = "tcp"
				changed = true
			}
		}
	}

	if protocol == "shadowtls" {
		if stream["network"] != "tcp" {
			stream["network"] = "tcp"
			changed = true
		}
		if stream["security"] != "none" {
			stream["security"] = "none"
			changed = true
		}
	}
	if network, _ := stream["network"].(string); network == "httpupgrade" {
		httpupgrade := childMap(stream, "httpupgradeSettings")
		if path, _ := httpupgrade["path"].(string); strings.TrimSpace(path) == "" {
			httpupgrade["path"] = "/"
			changed = true
		}
	}

	if changed {
		if raw, err := json.Marshal(settings); err == nil {
			inbound.Settings = string(raw)
		}
		if raw, err := json.Marshal(stream); err == nil {
			inbound.StreamSettings = string(raw)
		}
	}
}

// validateInbound rejects incomplete or broken configs before they reach the
// database, so the operator gets an actionable message instead of a core
// process that refuses to start.
func validateInbound(inbound *model.Inbound) error {
	if inbound.Port <= 0 || inbound.Port > 65535 {
		return common.NewError("端口必须在 1-65535 之间")
	}
	protocol := string(inbound.Protocol)
	switch protocol {
	case "vmess", "vless", "trojan", "shadowsocks", "dokodemo-door", "socks", "http",
		"hysteria2", "hysteria", "anytls", "tuic", "shadowtls":
	case "mtproto":
		return common.NewError("sing-box 内核不支持 MTProto")
	default:
		return common.NewError("不支持的协议: ", protocol)
	}

	settings := map[string]interface{}{}
	if strings.TrimSpace(inbound.Settings) != "" {
		if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
			return common.NewError("settings 不是合法 JSON")
		}
	}
	stream := map[string]interface{}{}
	if strings.TrimSpace(inbound.StreamSettings) != "" {
		if err := json.Unmarshal([]byte(inbound.StreamSettings), &stream); err != nil {
			return common.NewError("streamSettings 不是合法 JSON")
		}
	}

	firstClient := func() map[string]interface{} {
		clients, _ := settings["clients"].([]interface{})
		if len(clients) == 0 {
			return nil
		}
		client, _ := clients[0].(map[string]interface{})
		return client
	}

	switch protocol {
	case "vless", "vmess":
		client := firstClient()
		if client == nil {
			return common.NewError("缺少客户端配置（clients）")
		}
		if id, _ := client["id"].(string); strings.TrimSpace(id) == "" {
			return common.NewError("客户端 UUID 不能为空")
		}
		if protocol == "vless" {
			if dec, _ := settings["decryption"].(string); dec != "" && dec != "none" {
				return common.NewError("sing-box 内核不支持 VLESS Encryption（仅 Xray 内核支持），请保持 decryption=none")
			}
		}
	case "anytls":
		client := firstClient()
		if client == nil {
			return common.NewError("AnyTLS 需要客户端密码")
		}
		if pwd, _ := client["password"].(string); strings.TrimSpace(pwd) == "" {
			return common.NewError("AnyTLS 客户端密码不能为空")
		}
	case "tuic":
		client := firstClient()
		if client == nil {
			return common.NewError("TUIC 需要客户端 UUID 与密码")
		}
		uuid, _ := client["uuid"].(string)
		if strings.TrimSpace(uuid) == "" {
			uuid, _ = client["id"].(string)
		}
		if strings.TrimSpace(uuid) == "" {
			return common.NewError("TUIC 客户端 UUID 不能为空")
		}
		if pwd, _ := client["password"].(string); strings.TrimSpace(pwd) == "" {
			return common.NewError("TUIC 客户端密码不能为空")
		}
	case "shadowtls":
		if pwd, _ := settings["shadowtls_password"].(string); strings.TrimSpace(pwd) == "" {
			return common.NewError("ShadowTLS 密码不能为空")
		}
		if uuid, _ := settings["inner_uuid"].(string); strings.TrimSpace(uuid) == "" {
			return common.NewError("ShadowTLS 需要内层 VLESS UUID")
		}
		if hs, _ := settings["handshake_server"].(string); strings.TrimSpace(hs) == "" {
			return common.NewError("ShadowTLS 需要伪装握手站点（如 swdist.apple.com）")
		}
		innerPort := toInt(settings["inner_port"])
		if innerPort <= 0 || innerPort > 65535 {
			return common.NewError("ShadowTLS 内层端口必须在 1-65535 之间")
		}
		if innerPort == inbound.Port {
			return common.NewError("ShadowTLS 内层端口不能与外层端口相同")
		}
	case "trojan":
		client := firstClient()
		if client == nil {
			return common.NewError("缺少客户端配置（clients）")
		}
		if pwd, _ := client["password"].(string); strings.TrimSpace(pwd) == "" {
			return common.NewError("Trojan 密码不能为空")
		}
	case "shadowsocks":
		method, _ := settings["method"].(string)
		password, _ := settings["password"].(string)
		if strings.TrimSpace(method) == "" || strings.TrimSpace(password) == "" {
			return common.NewError("Shadowsocks 需要填写加密方式与密码")
		}
	case "hysteria2", "hysteria":
		client := firstClient()
		if client == nil {
			return common.NewError("Hysteria2 需要客户端认证密码")
		}
		if auth, _ := client["auth"].(string); strings.TrimSpace(auth) == "" {
			return common.NewError("Hysteria2 认证密码不能为空")
		}
		if hs, ok := stream["hysteriaSettings"].(map[string]interface{}); ok {
			if obfs, ok := hs["obfs"].(map[string]interface{}); ok {
				obfsType, _ := obfs["type"].(string)
				obfsPassword, _ := obfs["password"].(string)
				if strings.TrimSpace(obfsType) != "" && obfsType != "salamander" {
					return common.NewError("Hysteria2 obfs 仅支持 salamander")
				}
				if strings.TrimSpace(obfsType) != "" && strings.TrimSpace(obfsPassword) == "" {
					return common.NewError("启用 Hysteria2 obfs 后必须填写 obfs 密码")
				}
			}
		}
	}

	security, _ := stream["security"].(string)
	network, _ := stream["network"].(string)
	if protocol == "hysteria2" || protocol == "hysteria" {
		security = "tls"
		network = "hysteria"
	}
	if security == "" {
		security = "none"
	}
	if network == "" {
		network = "tcp"
	}

	// sing-box 内核支持的传输与安全层（mKCP/QUIC/XHTTP/Legacy XTLS 均不支持）
	switch network {
	case "tcp", "ws", "grpc", "httpupgrade", "http", "h2", "hysteria":
	case "kcp":
		return common.NewError("sing-box 内核不支持 mKCP 传输，请改用 tcp / ws / grpc / httpupgrade")
	case "quic":
		return common.NewError("sing-box 内核不支持 QUIC 传输，请改用 tcp / ws / grpc / httpupgrade 或 Hysteria2 / TUIC")
	case "xhttp":
		return common.NewError("sing-box 内核不支持 XHTTP 传输，请改用 tcp / ws / grpc / httpupgrade")
	default:
		return common.NewError("不支持的传输: ", network)
	}
	switch security {
	case "none", "tls", "reality":
	case "xtls":
		return common.NewError("sing-box 内核不支持 Legacy XTLS，请改用 tls + flow=xtls-rprx-vision 或 reality")
	default:
		return common.NewError("不支持的安全层: ", security)
	}
	if (protocol == "anytls" || protocol == "tuic") && security != "tls" {
		name := "AnyTLS"
		if protocol == "tuic" {
			name = "TUIC"
		}
		return common.NewError(name + " 必须使用 TLS（请选择证书）")
	}
	if protocol == "shadowtls" && security != "none" {
		return common.NewError("ShadowTLS 入站的安全层由 ShadowTLS 自己提供，请勿再启用 TLS/REALITY")
	}
	if (protocol == "anytls" || protocol == "tuic" || protocol == "shadowtls") && network != "tcp" {
		return common.NewError("该协议不支持选择传输层（固定 tcp）")
	}
	if protocol == "vless" || protocol == "vmess" {
		if client := firstClient(); client != nil {
			if flow, _ := client["flow"].(string); flow != "" && flow != "xtls-rprx-vision" {
				return common.NewError("仅支持 flow=xtls-rprx-vision")
			}
		}
	}
	if protocol == "trojan" {
		if client := firstClient(); client != nil {
			if flow, _ := client["flow"].(string); flow != "" {
				return common.NewError("Trojan 不支持 flow（sing-box 与 Xray 26 均已移除），如需 Vision 请改用 VLESS + TLS/REALITY")
			}
		}
	}

	if security == "reality" {
		reality, _ := stream["realitySettings"].(map[string]interface{})
		if reality == nil {
			return common.NewError("REALITY 缺少 realitySettings")
		}
		if pk, _ := reality["privateKey"].(string); strings.TrimSpace(pk) == "" {
			return common.NewError("REALITY 需要 privateKey（点「生成密钥」即可）")
		}
		if names, _ := reality["serverNames"].([]interface{}); len(names) == 0 {
			return common.NewError("REALITY 至少需要一个 serverName")
		}
		if network != "tcp" {
			return common.NewError("REALITY 仅支持 tcp 传输")
		}
	}

	if security == "tls" {
		tlsSettings, _ := stream["tlsSettings"].(map[string]interface{})
		if tlsSettings == nil {
			return common.NewError("TLS 缺少 tlsSettings")
		}
		certs, _ := tlsSettings["certificates"].([]interface{})
		if len(certs) == 0 {
			return common.NewError("TLS 需要配置证书")
		}
		cert, _ := certs[0].(map[string]interface{})
		certFile, _ := cert["certificateFile"].(string)
		keyFile, _ := cert["keyFile"].(string)
		if certFile != "" || keyFile != "" {
			if certFile == "" || keyFile == "" {
				return common.NewError("证书与私钥文件必须成对填写")
			}
			if _, err := os.Stat(certFile); err != nil {
				return common.NewError("证书文件不存在: ", certFile)
			}
			if _, err := os.Stat(keyFile); err != nil {
				return common.NewError("私钥文件不存在: ", keyFile)
			}
		} else {
			if content, _ := cert["certificate"].([]interface{}); len(content) == 0 {
				return common.NewError("TLS 证书内容不能为空")
			}
			if content, _ := cert["key"].([]interface{}); len(content) == 0 {
				return common.NewError("TLS 私钥内容不能为空")
			}
		}
	}
	return nil
}

// checkShadowTLSInnerPort makes sure the internal VLESS listener of a
// ShadowTLS inbound does not collide with any other inbound port.
func (s *InboundService) checkShadowTLSInnerPort(inbound *model.Inbound) error {
	if string(inbound.Protocol) != "shadowtls" {
		return nil
	}
	settings := map[string]interface{}{}
	if err := json.Unmarshal([]byte(inbound.Settings), &settings); err != nil {
		return nil
	}
	innerPort := toInt(settings["inner_port"])
	if innerPort == 0 {
		return nil
	}
	db := database.GetDB()
	var count int64
	if err := db.Model(model.Inbound{}).Where("port = ? AND id != ?", innerPort, inbound.Id).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return common.NewError("ShadowTLS 内层端口已被其他入站占用: ", innerPort)
	}
	return nil
}

func (s *InboundService) AddInbound(inbound *model.Inbound) error {
	normalizeInbound(inbound)
	if err := validateInbound(inbound); err != nil {
		return err
	}
	if err := s.checkShadowTLSInnerPort(inbound); err != nil {
		return err
	}
	exist, err := s.checkPortExist(inbound.Port, string(inbound.Protocol), inbound.StreamSettings, 0)
	if err != nil {
		return err
	}
	if exist {
		return common.NewError("端口已存在: ", inbound.Port)
	}
	db := database.GetDB()
	return db.Save(inbound).Error
}

func (s *InboundService) AddInbounds(inbounds []*model.Inbound) error {
	for _, inbound := range inbounds {
		exist, err := s.checkPortExist(inbound.Port, string(inbound.Protocol), inbound.StreamSettings, 0)
		if err != nil {
			return err
		}
		if exist {
			return common.NewError("端口已存在:", inbound.Port)
		}
	}

	db := database.GetDB()
	tx := db.Begin()
	var err error
	defer func() {
		if err == nil {
			tx.Commit()
		} else {
			tx.Rollback()
		}
	}()

	for _, inbound := range inbounds {
		err = tx.Save(inbound).Error
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *InboundService) DelInbound(id int) error {
	db := database.GetDB()
	return db.Delete(model.Inbound{}, id).Error
}

func (s *InboundService) GetInbound(id int) (*model.Inbound, error) {
	db := database.GetDB()
	inbound := &model.Inbound{}
	err := db.Model(model.Inbound{}).First(inbound, id).Error
	if err != nil {
		return nil, err
	}
	return inbound, nil
}

func (s *InboundService) UpdateInbound(inbound *model.Inbound) error {
	normalizeInbound(inbound)
	if err := validateInbound(inbound); err != nil {
		return err
	}
	if err := s.checkShadowTLSInnerPort(inbound); err != nil {
		return err
	}
	exist, err := s.checkPortExist(inbound.Port, string(inbound.Protocol), inbound.StreamSettings, inbound.Id)
	if err != nil {
		return err
	}
	if exist {
		return common.NewError("端口已存在: ", inbound.Port)
	}

	oldInbound, err := s.GetInbound(inbound.Id)
	if err != nil {
		return err
	}
	oldInbound.Up = inbound.Up
	oldInbound.Down = inbound.Down
	oldInbound.Total = inbound.Total
	oldInbound.Remark = inbound.Remark
	oldInbound.Enable = inbound.Enable
	oldInbound.ExpiryTime = inbound.ExpiryTime
	oldInbound.Listen = inbound.Listen
	oldInbound.Port = inbound.Port
	oldInbound.Protocol = inbound.Protocol
	oldInbound.Settings = inbound.Settings
	oldInbound.StreamSettings = inbound.StreamSettings
	oldInbound.Sniffing = inbound.Sniffing
	// Keep the existing tag: traffic stats are keyed by tag, and two
	// inbounds may share a port number (TCP + UDP), so rebuilding the tag from
	// the port collides with the sibling inbound and breaks its statistics.
	if oldInbound.Tag == "" {
		oldInbound.Tag = s.NextTag(inbound.Port)
	}

	db := database.GetDB()
	return db.Save(oldInbound).Error
}

func (s *InboundService) AddTraffic(traffics []*singbox.Traffic) (err error) {
	if len(traffics) == 0 {
		return nil
	}
	db := database.GetDB()
	db = db.Model(model.Inbound{})
	tx := db.Begin()
	defer func() {
		if err != nil {
			tx.Rollback()
		} else {
			tx.Commit()
		}
	}()
	for _, traffic := range traffics {
		if traffic.IsInbound {
			err = tx.Where("tag = ?", traffic.Tag).
				UpdateColumn("up", gorm.Expr("up + ?", traffic.Up)).
				UpdateColumn("down", gorm.Expr("down + ?", traffic.Down)).
				Error
			if err != nil {
				return
			}
		}
	}
	return
}

func (s *InboundService) DisableInvalidInbounds() (int64, error) {
	db := database.GetDB()
	now := time.Now().Unix() * 1000
	result := db.Model(model.Inbound{}).
		Where("((total > 0 and up + down >= total) or (expiry_time > 0 and expiry_time <= ?)) and enable = ?", now, true).
		Update("enable", false)
	err := result.Error
	count := result.RowsAffected
	return count, err
}

// toInt converts a decoded JSON number (float64) or string to int.
func toInt(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	}
	return 0
}
