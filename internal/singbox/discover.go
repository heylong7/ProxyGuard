package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

const (
	Default233BoyBinary      = "/etc/sing-box/bin/sing-box"
	DefaultMainConfigPath    = "/etc/sing-box/config.json"
	DefaultConfDirPath       = "/etc/sing-box/conf"
	DefaultGuardOutputPath   = "/etc/sing-box/conf/00-pg-guard.json"
	defaultFallbackInterface = "eth0"
	defaultFallbackSSHPort   = 22
	defaultFallbackTimezone  = "Asia/Shanghai"
)

type DiscoverOptions struct {
	CandidateBinaries []string
	MainConfig        string
	ConfDir           string
	GuardConfigOutput string
	ProcNetRoutePath  string
	EtcTimezonePath   string
	LocaltimePath     string
	SSHConfigPath     string
	SSHConfigDir      string
	Env               func(string) string
	Readlink          func(string) (string, error)
	LookPath          func(string) (string, error)
	Runner            sys.CommandRunner
}

type DiscoveredInbound struct {
	Tag        string
	Type       string
	Method     string
	Network    string
	ListenPort int
	SourceFile string
	Index      int
	Raw        map[string]any
}

type DiscoveredEnvironment struct {
	Binary         string
	SingBoxVersion config.Semver
	BuildTags      []string
	MainConfig     string
	ConfDir        string
	GuardOutput    string
	WANInterface   string
	SSHPort        int
	ProxyPorts     []config.ProxyPort
	Timezone       string
	Inbounds       []DiscoveredInbound
}

func (o *DiscoverOptions) applyDefaults() {
	if len(o.CandidateBinaries) == 0 {
		o.CandidateBinaries = []string{Default233BoyBinary}
	}
	if strings.TrimSpace(o.MainConfig) == "" {
		o.MainConfig = DefaultMainConfigPath
	}
	if strings.TrimSpace(o.ConfDir) == "" {
		o.ConfDir = DefaultConfDirPath
	}
	if strings.TrimSpace(o.GuardConfigOutput) == "" {
		o.GuardConfigOutput = DefaultGuardOutputPath
	}
	if strings.TrimSpace(o.ProcNetRoutePath) == "" {
		o.ProcNetRoutePath = "/proc/net/route"
	}
	if strings.TrimSpace(o.EtcTimezonePath) == "" {
		o.EtcTimezonePath = "/etc/timezone"
	}
	if strings.TrimSpace(o.LocaltimePath) == "" {
		o.LocaltimePath = "/etc/localtime"
	}
	if strings.TrimSpace(o.SSHConfigPath) == "" {
		o.SSHConfigPath = "/etc/ssh/sshd_config"
	}
	if strings.TrimSpace(o.SSHConfigDir) == "" {
		o.SSHConfigDir = "/etc/ssh/sshd_config.d"
	}
	if o.Env == nil {
		o.Env = os.Getenv
	}
	if o.Readlink == nil {
		o.Readlink = os.Readlink
	}
	if o.LookPath == nil {
		o.LookPath = exec.LookPath
	}
	if o.Runner == nil {
		o.Runner = sys.ExecRunner{}
	}
}

// DiscoverEnvironment verifies that sing-box and at least one valid proxy inbound
// are present, and auto-detects host network, SSH port, proxy ports, and timezone.
func DiscoverEnvironment(ctx context.Context, opts DiscoverOptions) (*DiscoveredEnvironment, error) {
	opts.applyDefaults()

	binPath, ver, tags, err := discoverSingBoxBinary(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !ver.AtLeast(config.MinSingBoxVersion) {
		return nil, fmt.Errorf("sing-box version %s is unsupported: require >= %s", ver, config.MinSingBoxVersion)
	}
	if !slices.Contains(tags, requiredClashAPITag) {
		return nil, fmt.Errorf("sing-box build tags %v missing required tag %q", tags, requiredClashAPITag)
	}

	inbounds, err := ScanProxyInbounds(opts.MainConfig, opts.ConfDir, opts.GuardConfigOutput)
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, fmt.Errorf("no valid sing-box proxy inbounds found under %s or %s; please create at least one inbound first", opts.MainConfig, opts.ConfDir)
	}

	sshPort := DetectSSHPort(opts.Env, opts.SSHConfigPath, opts.SSHConfigDir)
	proxyPorts := DeriveProxyPorts(inbounds, sshPort)
	if len(proxyPorts) == 0 {
		return nil, fmt.Errorf("discovered sing-box inbound ports conflict with ssh_port (%d) or yielded no valid proxy_ports", sshPort)
	}

	return &DiscoveredEnvironment{
		Binary:         binPath,
		SingBoxVersion: ver,
		BuildTags:      tags,
		MainConfig:     opts.MainConfig,
		ConfDir:        opts.ConfDir,
		GuardOutput:    opts.GuardConfigOutput,
		WANInterface:   DetectWANInterface(ctx, opts.ProcNetRoutePath, opts.Runner),
		SSHPort:        sshPort,
		ProxyPorts:     proxyPorts,
		Timezone:       DetectTimezone(opts.EtcTimezonePath, opts.LocaltimePath, opts.Readlink, opts.Env),
		Inbounds:       inbounds,
	}, nil
}

func discoverSingBoxBinary(ctx context.Context, opts DiscoverOptions) (string, config.Semver, []string, error) {
	var tried []string
	var lastErr error

	for _, cand := range opts.CandidateBinaries {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		tried = append(tried, cand)
		ver, tags, err := checkSingBoxVersion(ctx, cand, opts.Runner)
		if err == nil {
			return cand, ver, tags, nil
		}
		lastErr = err
	}

	if path, err := opts.LookPath("sing-box"); err == nil && strings.TrimSpace(path) != "" {
		if !slices.Contains(tried, path) {
			tried = append(tried, path)
			ver, tags, err := checkSingBoxVersion(ctx, path, opts.Runner)
			if err == nil {
				return path, ver, tags, nil
			}
			lastErr = err
		}
	}

	if lastErr != nil {
		return "", config.Semver{}, nil, fmt.Errorf("sing-box binary check failed (tried %v): %w", tried, lastErr)
	}
	return "", config.Semver{}, nil, errors.New("sing-box is not installed; please install sing-box and configure an inbound before running ProxyGuard")
}

// ScanProxyInbounds inspects mainConfig and confDir/*.json (excluding guardOutput)
// and returns all proxy inbounds that define a valid TCP/UDP listen_port.
func ScanProxyInbounds(mainConfig, confDir, guardOutput string) ([]DiscoveredInbound, error) {
	if _, err := os.Stat(mainConfig); err != nil {
		return nil, fmt.Errorf("sing-box main config %q not found: %w", mainConfig, err)
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return nil, fmt.Errorf("sing-box conf_dir %q not found: %w", confDir, err)
	}

	paths := []string{mainConfig}
	cleanGuard := filepath.Clean(guardOutput)
	var confFiles []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		full := filepath.Join(confDir, e.Name())
		if filepath.Clean(full) == cleanGuard {
			continue
		}
		confFiles = append(confFiles, full)
	}
	sort.Strings(confFiles)
	paths = append(paths, confFiles...)

	var result []DiscoveredInbound
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read sing-box config %q: %w", p, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse sing-box config %q: %w", p, err)
		}
		inbList, _ := doc["inbounds"].([]any)
		for idx, item := range inbList {
			inbMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			port, ok := jsonInt(inbMap["listen_port"])
			if !ok || port < 1 || port > 65535 {
				continue
			}
			inbType := strings.ToLower(strings.TrimSpace(jsonString(inbMap["type"])))
			switch inbType {
			case "", "tun", "redirect", "tproxy", "direct":
				continue
			}
			tag := strings.TrimSpace(jsonString(inbMap["tag"]))
			if tag == "" {
				tag = fmt.Sprintf("%s#inbound[%d]", filepath.Base(p), idx)
			}
			result = append(result, DiscoveredInbound{
				Tag:        tag,
				Type:       inbType,
				Method:     strings.TrimSpace(jsonString(inbMap["method"])),
				Network:    strings.ToLower(strings.TrimSpace(jsonString(inbMap["network"]))),
				ListenPort: port,
				SourceFile: p,
				Index:      idx,
				Raw:        inbMap,
			})
		}
	}
	return result, nil
}

// DeriveProxyPorts maps discovered inbounds to unique sorted ProxyPort entries,
// strictly excluding sshPort.
func DeriveProxyPorts(inbounds []DiscoveredInbound, sshPort int) []config.ProxyPort {
	seen := make(map[config.ProxyPort]struct{})
	var out []config.ProxyPort

	add := func(port int, proto config.Proto) {
		if port < 1 || port > 65535 || port == sshPort {
			return
		}
		key := config.ProxyPort{Port: port, Proto: proto}
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			out = append(out, key)
		}
	}

	for _, inb := range inbounds {
		switch inb.Network {
		case "tcp":
			add(inb.ListenPort, config.ProtoTCP)
			continue
		case "udp":
			add(inb.ListenPort, config.ProtoUDP)
			continue
		}

		switch inb.Type {
		case "vless", "vmess", "trojan", "http", "naive", "shadowtls", "anytls":
			add(inb.ListenPort, config.ProtoTCP)
		case "hysteria", "hysteria2", "tuic", "wireguard":
			add(inb.ListenPort, config.ProtoUDP)
		default:
			// shadowsocks, socks, mixed, or unknown types without explicit network filter
			add(inb.ListenPort, config.ProtoTCP)
			add(inb.ListenPort, config.ProtoUDP)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func DetectWANInterface(ctx context.Context, procNetRoutePath string, runner sys.CommandRunner) string {
	if raw, err := os.ReadFile(procNetRoutePath); err == nil {
		if iface := parseProcNetRouteDefault(string(raw)); iface != "" {
			return iface
		}
	}
	if runner != nil {
		if stdout, _, err := runner.Run(ctx, "ip", "route", "show", "default"); err == nil {
			if iface := parseIPRouteDefault(string(stdout)); iface != "" {
				return iface
			}
		}
	}
	return defaultFallbackInterface
}

func parseProcNetRouteDefault(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if i == 0 {
			continue // skip header
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		iface, dest, flagsHex := fields[0], fields[1], fields[3]
		if dest != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || flags&0x1 == 0 {
			continue
		}
		if iface != "" && iface != "lo" {
			return iface
		}
	}
	return ""
}

func parseIPRouteDefault(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" && fields[i+1] != "" && fields[i+1] != "lo" {
				return fields[i+1]
			}
		}
	}
	return ""
}

func DetectSSHPort(env func(string) string, sshdConfigPath, sshdConfigDir string) int {
	if env != nil {
		if conn := strings.TrimSpace(env("SSH_CONNECTION")); conn != "" {
			fields := strings.Fields(conn)
			if len(fields) == 4 {
				if p, err := strconv.Atoi(fields[3]); err == nil && p >= 1 && p <= 65535 {
					return p
				}
			}
		}
	}

	var files []string
	if strings.TrimSpace(sshdConfigDir) != "" {
		if entries, err := os.ReadDir(sshdConfigDir); err == nil {
			var dropIns []string
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
					dropIns = append(dropIns, filepath.Join(sshdConfigDir, e.Name()))
				}
			}
			sort.Strings(dropIns)
			files = append(files, dropIns...)
		}
	}
	if strings.TrimSpace(sshdConfigPath) != "" {
		files = append(files, sshdConfigPath)
	}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if p := parseSSHDPort(string(raw)); p > 0 {
			return p
		}
	}
	return defaultFallbackSSHPort
}

func parseSSHDPort(content string) int {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "Match") {
			break
		}
		if strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p >= 1 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}

func DetectTimezone(etcTimezonePath, localtimePath string, readlink func(string) (string, error), env func(string) string) string {
	tryTZ := func(candidate string) string {
		tz := strings.TrimSpace(candidate)
		if tz == "" {
			return ""
		}
		if _, err := time.LoadLocation(tz); err == nil {
			return tz
		}
		return ""
	}

	if raw, err := os.ReadFile(etcTimezonePath); err == nil {
		if firstLine, _, _ := strings.Cut(string(raw), "\n"); firstLine != "" {
			if tz := tryTZ(firstLine); tz != "" {
				return tz
			}
		}
	}

	if readlink != nil && strings.TrimSpace(localtimePath) != "" {
		if target, err := readlink(localtimePath); err == nil {
			slashed := filepath.ToSlash(target)
			if _, after, ok := strings.Cut(slashed, "zoneinfo/"); ok {
				if tz := tryTZ(after); tz != "" {
					return tz
				}
			}
		}
	}

	if env != nil {
		if tz := tryTZ(env("TZ")); tz != "" {
			return tz
		}
	}
	return defaultFallbackTimezone
}

func jsonString(v any) string {
	s, _ := v.(string)
	return s
}

func jsonInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), float64(int(n)) == n
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}
