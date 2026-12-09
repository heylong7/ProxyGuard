package blocker

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

const UFWRelayCommentTag = "pg-relay"

// BuildUFWRelayAllowArgs builds a safe `ufw allow` rule argument list for a relay IP
// on a single configured proxy port, enforcing the non-bypassable SSH hard guard.
func (b *IPBlocker) BuildUFWRelayAllowArgs(rawIP string, port int, proto config.Proto) ([]string, error) {
	addr, err := b.AssertSafeUFWRule(rawIP, port, proto)
	if err != nil {
		return nil, err
	}
	args := []string{
		"allow",
		"proto", string(proto),
		"from", addr.String(),
		"to", "any",
		"port", strconv.Itoa(port),
		"comment", UFWRelayCommentTag,
	}
	if !slices.Contains(args, "port") {
		return nil, errors.New("ufw hard guard violation: generated allow rule missing explicit port")
	}
	return args, nil
}

// BuildUFWRelayDeleteAllowArgs builds a semantic `ufw delete allow` argument list
// for a relay IP on a configured proxy port, enforcing the SSH hard guard.
func (b *IPBlocker) BuildUFWRelayDeleteAllowArgs(rawIP string, port int, proto config.Proto) ([]string, error) {
	addr, err := b.AssertSafeUFWRule(rawIP, port, proto)
	if err != nil {
		return nil, err
	}
	return []string{
		"delete", "allow",
		"proto", string(proto),
		"from", addr.String(),
		"to", "any",
		"port", strconv.Itoa(port),
	}, nil
}

// AllowRelayIPs ensures `ufw allow ... comment 'pg-relay'` rules exist for each
// IP across all configured proxy_ports. It NEVER runs `ufw enable` or touches ssh_port.
func AllowRelayIPs(ctx context.Context, cfg *config.Config, ips []string, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	b := NewIPBlocker(nil, nil, runner, cfg)
	existing, err := readAllUFWRules(ctx, runner)
	if err != nil {
		return err
	}

	for _, rawIP := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			return fmt.Errorf("invalid relay IP %q: %w", rawIP, err)
		}
		ipStr := addr.Unmap().String()
		for _, pp := range cfg.ProxyPorts {
			if hasMatchingRelayAllowRule(existing, ipStr, pp.Port, pp.Proto) {
				continue
			}
			args, err := b.BuildUFWRelayAllowArgs(ipStr, pp.Port, pp.Proto)
			if err != nil {
				return err
			}
			if _, stderr, err := runner.Run(ctx, "ufw", args...); err != nil {
				return fmt.Errorf("ufw allow relay failed: %w: %s", err, strings.TrimSpace(string(stderr)))
			}
		}
	}
	return nil
}

// RemoveRelayIPsFromUFW removes only rules matching IP, proxy port, protocol,
// ALLOW action, and the `pg-relay` comment tag by full semantic rule definition
// (including persisted rules when UFW is currently inactive).
func RemoveRelayIPsFromUFW(ctx context.Context, cfg *config.Config, ips []string, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	b := NewIPBlocker(nil, nil, runner, cfg)
	existing, err := readAllUFWRules(ctx, runner)
	if err != nil {
		return err
	}

	for _, rawIP := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
		if err != nil {
			return fmt.Errorf("invalid relay IP %q: %w", rawIP, err)
		}
		ipStr := addr.Unmap().String()
		for _, pp := range cfg.ProxyPorts {
			if !hasMatchingRelayAllowRule(existing, ipStr, pp.Port, pp.Proto) {
				continue
			}
			args, err := b.BuildUFWRelayDeleteAllowArgs(ipStr, pp.Port, pp.Proto)
			if err != nil {
				return err
			}
			if _, stderr, err := runner.Run(ctx, "ufw", args...); err != nil {
				return fmt.Errorf("ufw delete allow relay failed: %w: %s", err, strings.TrimSpace(string(stderr)))
			}
		}
	}
	return nil
}

// PurgeAllManagedUFWRules deletes all active or saved UFW rules carrying
// `pg-ipblock` or `pg-relay` comments while strictly refusing to touch sshPort.
func PurgeAllManagedUFWRules(ctx context.Context, sshPort int, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	rules, err := readAllUFWRules(ctx, runner)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Comment != UFWCommentTag && r.Comment != UFWRelayCommentTag {
			continue
		}
		if r.Port <= 0 || r.Port > 65535 || r.Port == sshPort {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action != "allow" && action != "deny" {
			continue
		}
		proto := strings.ToLower(string(r.Proto))
		if proto != string(config.ProtoTCP) && proto != string(config.ProtoUDP) {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(r.IP))
		if err != nil {
			continue
		}
		args := []string{
			"delete", action,
			"proto", proto,
			"from", addr.Unmap().String(),
			"to", "any",
			"port", strconv.Itoa(r.Port),
		}
		if _, delStderr, err := runner.Run(ctx, "ufw", args...); err != nil {
			return fmt.Errorf("ufw delete %s rule failed: %w: %s", r.Comment, err, strings.TrimSpace(string(delStderr)))
		}
	}
	return nil
}

// readAllUFWRules inspects `ufw status` and falls back to `ufw show added` when
// UFW is inactive so saved user rules can still be deduplicated and cleaned up.
func readAllUFWRules(ctx context.Context, runner sys.CommandRunner) ([]UFWRule, error) {
	stdout, stderr, err := runner.Run(ctx, "ufw", "status")
	if err != nil {
		return nil, fmt.Errorf("ufw status failed: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	outStr := string(stdout)
	rules := ParseUFWStatus(outStr)
	if strings.Contains(strings.ToLower(outStr), "status: inactive") || len(rules) == 0 {
		if addedOut, _, addErr := runner.Run(ctx, "ufw", "show", "added"); addErr == nil {
			for _, r := range ParseUFWShowAdded(string(addedOut)) {
				if !slices.Contains(rules, r) {
					rules = append(rules, r)
				}
			}
		}
	}
	return rules, nil
}

// ParseUFWShowAdded parses `ufw show added` lines such as:
// `ufw allow proto tcp from 198.51.100.10 to any port 443 comment 'pg-relay'`
// `ufw insert 1 deny proto udp from 203.0.113.20 to any port 8443 comment 'pg-ipblock'`
func ParseUFWShowAdded(output string) []UFWRule {
	var rules []UFWRule
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		comment := ""
		beforeComment := line
		if lhs, rhs, ok := strings.Cut(line, " comment "); ok {
			beforeComment = lhs
			comment = strings.Trim(strings.TrimSpace(rhs), "'\"")
		}

		fields := strings.Fields(beforeComment)
		if len(fields) < 4 {
			continue
		}
		idx := 1
		if fields[idx] == "insert" {
			if len(fields) < 6 {
				continue
			}
			idx += 2
		}
		action := strings.ToUpper(fields[idx])
		if action != "ALLOW" && action != "DENY" {
			continue
		}

		var proto config.Proto
		var ipStr string
		var port int
		for i := idx + 1; i < len(fields)-1; i++ {
			switch fields[i] {
			case "proto":
				proto = config.Proto(strings.ToLower(fields[i+1]))
				i++
			case "from":
				ipStr = strings.TrimSpace(fields[i+1])
				if addr, err := netip.ParseAddr(ipStr); err == nil {
					ipStr = addr.Unmap().String()
				}
				i++
			case "port":
				if p, err := strconv.Atoi(fields[i+1]); err == nil {
					port = p
				}
				i++
			}
		}

		if (proto == config.ProtoTCP || proto == config.ProtoUDP) && port >= 1 && port <= 65535 && ipStr != "" {
			rules = append(rules, UFWRule{
				IP:      ipStr,
				Port:    port,
				Proto:   proto,
				Action:  action,
				Comment: comment,
			})
		}
	}
	return rules
}

// ClearManagedTCQdiscs deletes ONLY qdiscs that carry ProxyGuard's own HTB
// sentinel classes (`1:999` on wan, `2:999` on ifb) or ProxyGuard's own mirred /
// police ingress filters, leaving any pre-existing admin QoS untouched.
func ClearManagedTCQdiscs(ctx context.Context, wanIface, ifbDevice string, hasPGLimits bool, runner sys.CommandRunner) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}

	ifb := strings.TrimSpace(ifbDevice)
	ifbOwnedByPG := false
	if ifb != "" {
		if out, _, err := runner.Run(ctx, "tc", "class", "show", "dev", ifb); err == nil {
			if strings.Contains(string(out), "class htb 2:999") {
				ifbOwnedByPG = true
				_, _, _ = runner.Run(ctx, "tc", "qdisc", "del", "dev", ifb, "root")
			}
		}
	}

	wan := strings.TrimSpace(wanIface)
	if wan == "" {
		return
	}
	if out, _, err := runner.Run(ctx, "tc", "class", "show", "dev", wan); err == nil {
		if strings.Contains(string(out), "class htb 1:999") {
			_, _, _ = runner.Run(ctx, "tc", "qdisc", "del", "dev", wan, "root")
		}
	}

	if qOut, _, err := runner.Run(ctx, "tc", "qdisc", "show", "dev", wan); err == nil && strings.Contains(string(qOut), "ingress") {
		if fOut, _, ferr := runner.Run(ctx, "tc", "filter", "show", "dev", wan, "parent", "ffff:"); ferr == nil {
			filters := string(fOut)
			mirredToPG := ifb != "" && strings.Contains(filters, "mirred") && strings.Contains(filters, ifb) && (ifbOwnedByPG || hasPGLimits)
			policeByPG := hasPGLimits && strings.Contains(strings.ToLower(filters), "police") && strings.Contains(filters, "flowid :1")
			if mirredToPG || policeByPG {
				_, _, _ = runner.Run(ctx, "tc", "qdisc", "del", "dev", wan, "ingress")
			}
		}
	}
}

func hasMatchingRelayAllowRule(rules []UFWRule, ip string, port int, proto config.Proto) bool {
	for _, r := range rules {
		if r.IP == ip && r.Port == port && r.Proto == proto && strings.EqualFold(r.Action, "ALLOW") && r.Comment == UFWRelayCommentTag {
			return true
		}
	}
	return false
}
