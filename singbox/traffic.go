package singbox

// Traffic is one inbound/outbound traffic counter sample returned by the
// sing-box v2ray stats API.
type Traffic struct {
	IsInbound bool
	Tag       string
	Up        int64
	Down      int64
}
