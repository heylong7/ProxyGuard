package singbox

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type UserShareExport struct {
	User         string
	InboundTag   string
	Protocol     string
	Host         string
	Port         int
	ShareURI     string
	OutboundJSON string
}

type ExportOptions struct {
	MainConfig   string
	ConfDir      string
	GuardOutput  string
	UserFilter   string
	HostOverride string
	WANInterface string
	PublicIPFunc func(ctx context.Context, wanIface string) string
}

// DeriveRealityPublicKey derives the base64url X25519 public key from a sing-box
// tls.reality.private_key string.
func DeriveRealityPublicKey(privateKeyB64 string) (string, error) {
	trimmed := strings.TrimSpace(privateKeyB64)
	if trimmed == "" {
		return "", errors.New("reality private_key is empty")
	}

	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	var privBytes []byte
	var decErr error
	for _, enc := range encodings {
		b, err := enc.DecodeString(trimmed)
		if err == nil && len(b) == 32 {
			privBytes = b
			break
		}
		if err != nil {
			decErr = err
		}
	}
	if len(privBytes) != 32 {
		if decErr != nil {
			return "", fmt.Errorf("decode reality private_key: %w", decErr)
		}
		return "", fmt.Errorf("invalid reality private_key length (expected 32 bytes)")
	}

	key, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return "", fmt.Errorf("derive X25519 public key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// ExportUserShares builds standard share URIs (ready for s-ui / sing-box import)
// and sing-box outbound JSON snippets for all (or a filtered) named inbound user.
func ExportUserShares(ctx context.Context, opts ExportOptions) ([]UserShareExport, error) {
	inbounds, err := ScanProxyInbounds(opts.MainConfig, opts.ConfDir, opts.GuardOutput)
	if err != nil {
		return nil, err
	}

	host := strings.TrimSpace(opts.HostOverride)
	if host == "" {
		if opts.PublicIPFunc != nil {
			host = strings.TrimSpace(opts.PublicIPFunc(ctx, opts.WANInterface))
		} else {
			host = DetectPublicHost(ctx, opts.WANInterface)
		}
	}
	if host == "" {
		host = "YOUR_EXIT_IP"
	}

	filterUser := strings.TrimSpace(opts.UserFilter)
	var exports []UserShareExport

	for _, inb := range inbounds {
		usersRaw, _ := inb.Raw["users"].([]any)
		for _, item := range usersRaw {
			uMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(jsonString(uMap["name"]))
			if name == "" {
				continue
			}
			if filterUser != "" && name != filterUser {
				continue
			}

			remark := name
			if len(inbounds) > 1 {
				remark = fmt.Sprintf("%s-%s", inb.Tag, name)
			}
			uri, outboundMap, err := buildProtocolExport(inb, uMap, name, host, remark, len(inbounds) > 1)
			if err != nil {
				return nil, fmt.Errorf("export %s on inbound %q: %w", name, inb.Tag, err)
			}
			outboundRaw, err := json.MarshalIndent(outboundMap, "", "  ")
			if err != nil {
				return nil, fmt.Errorf("marshal outbound json for %s: %w", name, err)
			}
			exports = append(exports, UserShareExport{
				User:         name,
				InboundTag:   inb.Tag,
				Protocol:     inb.Type,
				Host:         host,
				Port:         inb.ListenPort,
				ShareURI:     uri,
				OutboundJSON: string(outboundRaw),
			})
		}
	}

	if filterUser != "" && len(exports) == 0 {
		return nil, fmt.Errorf("user %q has no exportable inbound credentials", filterUser)
	}
	return exports, nil
}

// DetectPublicHost inspects local interfaces for a global public IPv4/IPv6 address,
// falling back to a brief external IP lookup for 1:1 NAT cloud instances.
func DetectPublicHost(ctx context.Context, preferredIface string) string {
	if ip := detectPublicNICAddr(preferredIface); ip != "" {
		return ip
	}
	endpoints := []string{"https://api4.ipify.org", "https://icanhazip.com"}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Second}

	for _, ep := range endpoints {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			cand := strings.TrimSpace(string(body))
			if addr, err := netip.ParseAddr(cand); err == nil && isPublicUnicast(addr) {
				return addr.String()
			}
		}
	}
	return ""
}

func detectPublicNICAddr(preferredIface string) string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var fallbackV4, fallbackV6 string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !isPublicUnicast(addr) {
				continue
			}
			if addr.Is4() {
				if iface.Name == preferredIface {
					return addr.String()
				}
				if fallbackV4 == "" {
					fallbackV4 = addr.String()
				}
			} else if fallbackV6 == "" {
				fallbackV6 = addr.String()
			}
		}
	}
	if fallbackV4 != "" {
		return fallbackV4
	}
	return fallbackV6
}

func isPublicUnicast(addr netip.Addr) bool {
	return addr.IsValid() &&
		!addr.IsLoopback() &&
		!addr.IsPrivate() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast() &&
		!addr.IsMulticast() &&
		!addr.IsUnspecified()
}

func buildProtocolExport(inb DiscoveredInbound, uMap map[string]any, userName, host, remark string, multiInbound bool) (string, map[string]any, error) {
	hostPort := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(inb.ListenPort))
	outTag := "out-" + userName
	if multiInbound {
		outTag = fmt.Sprintf("out-%s-%s", inb.Tag, userName)
	}

	tlsInfo, err := extractInboundTLS(inb.Raw)
	if err != nil {
		return "", nil, err
	}
	trInfo := extractInboundTransport(inb.Raw)

	switch inb.Type {
	case "vless":
		uuid := strings.TrimSpace(jsonString(uMap["uuid"]))
		if uuid == "" {
			return "", nil, errors.New("missing vless uuid")
		}
		flow := strings.TrimSpace(jsonString(uMap["flow"]))

		q := url.Values{}
		q.Set("encryption", "none")
		q.Set("type", trInfo.URIType)
		if flow != "" {
			q.Set("flow", flow)
		}
		applyTransportQuery(q, trInfo)
		applyTLSQuery(q, tlsInfo)

		uri := fmt.Sprintf("vless://%s@%s?%s#%s",
			url.PathEscape(uuid), hostPort, q.Encode(), url.PathEscape(remark))

		ob := map[string]any{
			"type":        "vless",
			"tag":         outTag,
			"server":      strings.Trim(host, "[]"),
			"server_port": inb.ListenPort,
			"uuid":        uuid,
		}
		if flow != "" {
			ob["flow"] = flow
		}
		if tlsObj := buildOutboundTLSObject(tlsInfo); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if trInfo.Raw != nil {
			ob["transport"] = trInfo.Raw
		}
		return uri, ob, nil

	case "hysteria2":
		pwd := strings.TrimSpace(jsonString(uMap["password"]))
		if pwd == "" {
			return "", nil, errors.New("missing hysteria2 password")
		}
		q := url.Values{}
		if tlsInfo.ServerName != "" {
			q.Set("sni", tlsInfo.ServerName)
		}
		if len(tlsInfo.ALPN) > 0 {
			q.Set("alpn", strings.Join(tlsInfo.ALPN, ","))
		}
		if obfsMap, ok := inb.Raw["obfs"].(map[string]any); ok {
			if obfsType := strings.TrimSpace(jsonString(obfsMap["type"])); obfsType != "" {
				q.Set("obfs", obfsType)
				if obfsPwd := strings.TrimSpace(jsonString(obfsMap["password"])); obfsPwd != "" {
					q.Set("obfs-password", obfsPwd)
				}
			}
		}
		rawQuery := q.Encode()
		uri := fmt.Sprintf("hy2://%s@%s", url.PathEscape(pwd), hostPort)
		if rawQuery != "" {
			uri += "?" + rawQuery
		}
		uri += "#" + url.PathEscape(remark)

		ob := map[string]any{
			"type":        "hysteria2",
			"tag":         outTag,
			"server":      strings.Trim(host, "[]"),
			"server_port": inb.ListenPort,
			"password":    pwd,
		}
		if tlsObj := buildOutboundTLSObject(tlsInfo); tlsObj != nil {
			ob["tls"] = tlsObj
		} else {
			ob["tls"] = map[string]any{"enabled": true}
		}
		if obfsMap, ok := inb.Raw["obfs"].(map[string]any); ok {
			ob["obfs"] = obfsMap
		}
		return uri, ob, nil

	case "trojan":
		pwd := strings.TrimSpace(jsonString(uMap["password"]))
		if pwd == "" {
			return "", nil, errors.New("missing trojan password")
		}
		q := url.Values{}
		q.Set("type", trInfo.URIType)
		applyTransportQuery(q, trInfo)
		applyTLSQuery(q, tlsInfo)

		uri := fmt.Sprintf("trojan://%s@%s?%s#%s",
			url.PathEscape(pwd), hostPort, q.Encode(), url.PathEscape(remark))

		ob := map[string]any{
			"type":        "trojan",
			"tag":         outTag,
			"server":      strings.Trim(host, "[]"),
			"server_port": inb.ListenPort,
			"password":    pwd,
		}
		if tlsObj := buildOutboundTLSObject(tlsInfo); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if trInfo.Raw != nil {
			ob["transport"] = trInfo.Raw
		}
		return uri, ob, nil

	case "tuic":
		uuid := strings.TrimSpace(jsonString(uMap["uuid"]))
		pwd := strings.TrimSpace(jsonString(uMap["password"]))
		if uuid == "" {
			return "", nil, errors.New("missing tuic uuid")
		}
		cc := strings.TrimSpace(jsonString(inb.Raw["congestion_control"]))
		if cc == "" {
			cc = "bbr"
		}
		q := url.Values{}
		q.Set("congestion_control", cc)
		if tlsInfo.ServerName != "" {
			q.Set("sni", tlsInfo.ServerName)
		}
		if len(tlsInfo.ALPN) > 0 {
			q.Set("alpn", strings.Join(tlsInfo.ALPN, ","))
		}

		uri := fmt.Sprintf("tuic://%s:%s@%s?%s#%s",
			url.PathEscape(uuid), url.PathEscape(pwd), hostPort, q.Encode(), url.PathEscape(remark))

		ob := map[string]any{
			"type":               "tuic",
			"tag":                outTag,
			"server":             strings.Trim(host, "[]"),
			"server_port":        inb.ListenPort,
			"uuid":               uuid,
			"password":           pwd,
			"congestion_control": cc,
		}
		if tlsObj := buildOutboundTLSObject(tlsInfo); tlsObj != nil {
			ob["tls"] = tlsObj
		} else {
			ob["tls"] = map[string]any{"enabled": true}
		}
		return uri, ob, nil

	case "shadowsocks":
		userPwd := strings.TrimSpace(jsonString(uMap["password"]))
		serverPwd := strings.TrimSpace(jsonString(inb.Raw["password"]))
		if userPwd == "" {
			return "", nil, errors.New("missing shadowsocks user password")
		}
		combinedPwd := userPwd
		if serverPwd != "" && strings.HasPrefix(strings.ToLower(inb.Method), "2022-blake3-") {
			combinedPwd = serverPwd + ":" + userPwd
		}
		userInfo := base64.RawURLEncoding.EncodeToString([]byte(inb.Method + ":" + combinedPwd))
		uri := fmt.Sprintf("ss://%s@%s#%s", userInfo, hostPort, url.PathEscape(remark))

		ob := map[string]any{
			"type":        "shadowsocks",
			"tag":         outTag,
			"server":      strings.Trim(host, "[]"),
			"server_port": inb.ListenPort,
			"method":      inb.Method,
			"password":    combinedPwd,
		}
		return uri, ob, nil

	case "vmess":
		uuid := strings.TrimSpace(jsonString(uMap["uuid"]))
		if uuid == "" {
			return "", nil, errors.New("missing vmess uuid")
		}
		tlsVal := ""
		if tlsInfo.Enabled {
			tlsVal = "tls"
		}
		vmessType := "none"
		vmessPath := trInfo.Path
		if trInfo.URIType == "grpc" {
			vmessType = "gun"
			if vmessPath == "" {
				vmessPath = trInfo.ServiceName
			}
		}
		v2rayJSON := map[string]any{
			"v":    "2",
			"ps":   remark,
			"add":  strings.Trim(host, "[]"),
			"port": strconv.Itoa(inb.ListenPort),
			"id":   uuid,
			"aid":  "0",
			"net":  trInfo.URIType,
			"type": vmessType,
			"host": trInfo.Host,
			"path": vmessPath,
			"tls":  tlsVal,
			"sni":  tlsInfo.ServerName,
		}
		rawV2, _ := json.Marshal(v2rayJSON)
		uri := "vmess://" + base64.StdEncoding.EncodeToString(rawV2)

		ob := map[string]any{
			"type":        "vmess",
			"tag":         outTag,
			"server":      strings.Trim(host, "[]"),
			"server_port": inb.ListenPort,
			"uuid":        uuid,
			"security":    "auto",
		}
		if tlsObj := buildOutboundTLSObject(tlsInfo); tlsObj != nil {
			ob["tls"] = tlsObj
		}
		if trInfo.Raw != nil {
			ob["transport"] = trInfo.Raw
		}
		return uri, ob, nil

	default:
		return "", nil, fmt.Errorf("unsupported export protocol %q", inb.Type)
	}
}

type parsedTLS struct {
	Enabled    bool
	ServerName string
	ALPN       []string
	Reality    bool
	PublicKey  string
	ShortID    string
}

func extractInboundTLS(inbRaw map[string]any) (parsedTLS, error) {
	var res parsedTLS
	tlsMap, ok := inbRaw["tls"].(map[string]any)
	if !ok {
		return res, nil
	}
	enabled, hasEnabled := tlsMap["enabled"].(bool)
	if hasEnabled && !enabled {
		return res, nil
	}
	res.Enabled = true
	res.ServerName = strings.TrimSpace(jsonString(tlsMap["server_name"]))

	if alpnList, ok := tlsMap["alpn"].([]any); ok {
		for _, a := range alpnList {
			if s := strings.TrimSpace(jsonString(a)); s != "" {
				res.ALPN = append(res.ALPN, s)
			}
		}
	} else if s := strings.TrimSpace(jsonString(tlsMap["alpn"])); s != "" {
		res.ALPN = []string{s}
	}

	if realityMap, ok := tlsMap["reality"].(map[string]any); ok {
		rEnabled, rHas := realityMap["enabled"].(bool)
		if !rHas || rEnabled {
			res.Reality = true
			priv := strings.TrimSpace(jsonString(realityMap["private_key"]))
			pub, err := DeriveRealityPublicKey(priv)
			if err != nil {
				return res, err
			}
			res.PublicKey = pub
			if sidList, ok := realityMap["short_id"].([]any); ok && len(sidList) > 0 {
				res.ShortID = strings.TrimSpace(jsonString(sidList[0]))
			} else if sidStr := strings.TrimSpace(jsonString(realityMap["short_id"])); sidStr != "" {
				res.ShortID = sidStr
			}
			if res.ServerName == "" {
				if hs, ok := realityMap["handshake"].(map[string]any); ok {
					res.ServerName = strings.TrimSpace(jsonString(hs["server"]))
				}
			}
		}
	}
	return res, nil
}

func applyTLSQuery(q url.Values, t parsedTLS) {
	if !t.Enabled {
		q.Set("security", "none")
		return
	}
	if t.Reality {
		q.Set("security", "reality")
		q.Set("fp", "chrome")
		q.Set("pbk", t.PublicKey)
		if t.ShortID != "" {
			q.Set("sid", t.ShortID)
		}
		if t.ServerName != "" {
			q.Set("sni", t.ServerName)
		}
		return
	}
	q.Set("security", "tls")
	if t.ServerName != "" {
		q.Set("sni", t.ServerName)
	}
	if len(t.ALPN) > 0 {
		q.Set("alpn", strings.Join(t.ALPN, ","))
	}
}

func buildOutboundTLSObject(t parsedTLS) map[string]any {
	if !t.Enabled {
		return nil
	}
	obj := map[string]any{
		"enabled": true,
	}
	if t.ServerName != "" {
		obj["server_name"] = t.ServerName
	}
	if len(t.ALPN) > 0 {
		obj["alpn"] = t.ALPN
	}
	if t.Reality {
		obj["utls"] = map[string]any{
			"enabled":     true,
			"fingerprint": "chrome",
		}
		realityObj := map[string]any{
			"enabled":    true,
			"public_key": t.PublicKey,
		}
		if t.ShortID != "" {
			realityObj["short_id"] = t.ShortID
		}
		obj["reality"] = realityObj
	}
	return obj
}

type parsedTransport struct {
	URIType     string
	Path        string
	Host        string
	ServiceName string
	Raw         map[string]any
}

func extractInboundTransport(inbRaw map[string]any) parsedTransport {
	res := parsedTransport{URIType: "tcp"}
	trMap, ok := inbRaw["transport"].(map[string]any)
	if !ok || len(trMap) == 0 {
		return res
	}
	trType := strings.ToLower(strings.TrimSpace(jsonString(trMap["type"])))
	if trType == "" {
		return res
	}
	res.Raw = trMap
	res.URIType = trType
	res.Path = strings.TrimSpace(jsonString(trMap["path"]))
	res.ServiceName = strings.TrimSpace(jsonString(trMap["service_name"]))

	if hdrs, ok := trMap["headers"].(map[string]any); ok {
		if h := strings.TrimSpace(jsonString(hdrs["Host"])); h != "" {
			res.Host = h
		} else if h := strings.TrimSpace(jsonString(hdrs["host"])); h != "" {
			res.Host = h
		}
	}
	if res.Host == "" {
		if hostList, ok := trMap["host"].([]any); ok && len(hostList) > 0 {
			res.Host = strings.TrimSpace(jsonString(hostList[0]))
		} else if h := strings.TrimSpace(jsonString(trMap["host"])); h != "" {
			res.Host = h
		}
	}
	return res
}

func applyTransportQuery(q url.Values, tr parsedTransport) {
	if tr.Path != "" {
		q.Set("path", tr.Path)
	}
	if tr.Host != "" {
		q.Set("host", tr.Host)
	}
	if tr.ServiceName != "" {
		q.Set("serviceName", tr.ServiceName)
	}
}
