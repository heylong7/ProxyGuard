package blocker_test

import (
	"context"
	"strings"
	"testing"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/config"
)

type relayUFWRunner struct {
	statusOut string
	addedOut  string
	tcOut     map[string]string
	calls     [][]string
}

func (r *relayUFWRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if name == "ufw" && len(args) == 1 && args[0] == "status" {
		return []byte(r.statusOut), nil, nil
	}
	if name == "ufw" && len(args) == 2 && args[0] == "show" && args[1] == "added" {
		return []byte(r.addedOut), nil, nil
	}
	if name == "tc" && r.tcOut != nil {
		key := strings.Join(call, " ")
		if out, ok := r.tcOut[key]; ok {
			return []byte(out), nil, nil
		}
	}
	return nil, nil, nil
}

func sampleRelayConfig() *config.Config {
	return &config.Config{
		SSHPort: 8086,
		ProxyPorts: []config.ProxyPort{
			{Port: 443, Proto: config.ProtoTCP},
			{Port: 8443, Proto: config.ProtoUDP},
		},
	}
}

func TestRelayUFWAllowDeleteEnforcesSSHHardGuardAndNeverCallsEnable(t *testing.T) {
	cfg := sampleRelayConfig()
	b := blocker.NewIPBlocker(nil, nil, nil, cfg)

	// Attempting to generate allow or delete allow on SSH port 8086 MUST fail hard guard!
	if _, err := b.BuildUFWRelayAllowArgs("198.51.100.10", 8086, config.ProtoTCP); err == nil {
		t.Fatalf("expected SSH port 8086 to be rejected by BuildUFWRelayAllowArgs")
	}
	if _, err := b.BuildUFWRelayDeleteAllowArgs("198.51.100.10", 8086, config.ProtoTCP); err == nil {
		t.Fatalf("expected SSH port 8086 to be rejected by BuildUFWRelayDeleteAllowArgs")
	}
	// Unlisted port MUST fail hard guard!
	if _, err := b.BuildUFWRelayAllowArgs("198.51.100.10", 9999, config.ProtoTCP); err == nil {
		t.Fatalf("expected non-whitelisted port 9999 to be rejected")
	}

	// AllowRelayIPs skips already-present 443/tcp pg-relay rule and adds missing 8443/udp + IPv6 rules
	runner := &relayUFWRunner{
		statusOut: "Status: active\n\nTo                         Action      From\n--                         ------      ----\n8086/tcp                   ALLOW       Anywhere\n443/tcp                    ALLOW       198.51.100.10              # pg-relay\n",
	}
	if err := blocker.AllowRelayIPs(context.Background(), cfg, []string{"198.51.100.10", "2001:db8::10"}, runner); err != nil {
		t.Fatalf("AllowRelayIPs failed: %v", err)
	}

	var allowCmds []string
	for _, c := range runner.calls {
		joined := strings.Join(c, " ")
		if strings.Contains(joined, "enable") {
			t.Fatalf("AllowRelayIPs must NEVER call ufw enable: %s", joined)
		}
		if strings.Contains(joined, "8086") {
			t.Fatalf("AllowRelayIPs must NEVER touch ssh_port 8086: %s", joined)
		}
		if len(c) > 1 && c[1] == "allow" {
			allowCmds = append(allowCmds, joined)
		}
	}
	if len(allowCmds) != 3 {
		t.Fatalf("expected 3 missing allow rules added (8443 for v4 + 443,8443 for v6), got %d: %v", len(allowCmds), allowCmds)
	}

	// RemoveRelayIPsFromUFW must delete ONLY rules with comment `pg-relay`, leaving manual rules and `pg-ipblock` untouched!
	delRunner := &relayUFWRunner{
		statusOut: "Status: active\n\nTo                         Action      From\n--                         ------      ----\n" +
			"443/tcp                    ALLOW       198.51.100.10              # pg-relay\n" +
			"8443/udp                   ALLOW       198.51.100.10              # manual-keep\n" +
			"443/tcp                    DENY        203.0.113.20               # pg-ipblock\n",
	}
	if err := blocker.RemoveRelayIPsFromUFW(context.Background(), cfg, []string{"198.51.100.10"}, delRunner); err != nil {
		t.Fatalf("RemoveRelayIPsFromUFW failed: %v", err)
	}
	var delCmds []string
	for _, c := range delRunner.calls {
		if len(c) > 1 && c[1] == "delete" {
			delCmds = append(delCmds, strings.Join(c, " "))
		}
	}
	if len(delCmds) != 1 || delCmds[0] != "ufw delete allow proto tcp from 198.51.100.10 to any port 443" {
		t.Fatalf("expected only 443/tcp pg-relay rule deleted, got: %v", delCmds)
	}

	// PurgeAllManagedUFWRules cleans both pg-relay and pg-ipblock while skipping manual rules and ssh_port
	purgeRunner := &relayUFWRunner{
		statusOut: "Status: active\n\nTo                         Action      From\n--                         ------      ----\n" +
			"8086/tcp                   ALLOW       198.51.100.10              # pg-relay\n" +
			"443/tcp                    ALLOW       198.51.100.10              # pg-relay\n" +
			"8443/udp                   DENY        203.0.113.20               # pg-ipblock\n" +
			"443/tcp                    ALLOW       192.0.2.5                  # manual\n",
	}
	if err := blocker.PurgeAllManagedUFWRules(context.Background(), 8086, purgeRunner); err != nil {
		t.Fatalf("PurgeAllManagedUFWRules failed: %v", err)
	}
	var purgeCmds []string
	for _, c := range purgeRunner.calls {
		if len(c) > 1 && c[1] == "delete" {
			purgeCmds = append(purgeCmds, strings.Join(c, " "))
		}
	}
	if len(purgeCmds) != 2 {
		t.Fatalf("expected 2 managed rules purged (never 8086 or manual), got: %v", purgeCmds)
	}
}

func TestInactiveUFWCleansPersistedRulesViaShowAdded(t *testing.T) {
	cfg := sampleRelayConfig()
	runner := &relayUFWRunner{
		statusOut: "Status: inactive\n",
		addedOut: strings.Join([]string{
			"Added user rules (see 'ufw status' for running firewall):",
			"ufw allow 8086/tcp",
			"ufw allow proto tcp from 198.51.100.10 to any port 443 comment 'pg-relay'",
			"ufw insert 1 deny proto udp from 203.0.113.20 to any port 8443 comment 'pg-ipblock'",
			"ufw allow proto tcp from 192.0.2.9 to any port 443 comment 'admin-custom'",
		}, "\n"),
	}

	if err := blocker.RemoveRelayIPsFromUFW(context.Background(), cfg, []string{"198.51.100.10"}, runner); err != nil {
		t.Fatalf("RemoveRelayIPsFromUFW on inactive ufw failed: %v", err)
	}
	var delRelay []string
	for _, c := range runner.calls {
		if len(c) > 1 && c[1] == "delete" {
			delRelay = append(delRelay, strings.Join(c, " "))
		}
	}
	if len(delRelay) != 1 || delRelay[0] != "ufw delete allow proto tcp from 198.51.100.10 to any port 443" {
		t.Fatalf("expected inactive saved pg-relay rule deleted, got: %v", delRelay)
	}

	runner.calls = nil
	if err := blocker.PurgeAllManagedUFWRules(context.Background(), 8086, runner); err != nil {
		t.Fatalf("PurgeAllManagedUFWRules on inactive ufw failed: %v", err)
	}
	var delAll []string
	for _, c := range runner.calls {
		if len(c) > 1 && c[1] == "delete" {
			delAll = append(delAll, strings.Join(c, " "))
		}
	}
	if len(delAll) != 2 {
		t.Fatalf("expected both saved pg-relay and pg-ipblock deleted when ufw inactive, got: %v", delAll)
	}
}

func TestClearManagedTCQdiscsPreservesNonProxyGuardQoS(t *testing.T) {
	// Case 1: Host has pre-existing custom admin HTB & ingress filter not created by ProxyGuard -> ZERO `tc qdisc del`!
	foreignRunner := &relayUFWRunner{
		tcOut: map[string]string{
			"tc class show dev eth0":                   "class htb 1:1 root rate 1Gbit\nclass htb 1:10 parent 1:1 rate 500Mbit\n",
			"tc qdisc show dev eth0":                   "qdisc htb 1: root refcnt 2 r2q 10 default 10\nqdisc ingress ffff: parent ffff:fff1 ----------------\n",
			"tc filter show dev eth0 parent ffff:":     "filter protocol ip pref 1 u32 match ip src 192.0.2.1/32 police 0x1 rate 100Mbit burst 64Kb\n",
			"tc class show dev ifb0":                   "",
		},
	}
	blocker.ClearManagedTCQdiscs(context.Background(), "eth0", "ifb0", false, foreignRunner)
	for _, c := range foreignRunner.calls {
		if len(c) >= 3 && c[0] == "tc" && c[1] == "qdisc" && c[2] == "del" {
			t.Fatalf("ClearManagedTCQdiscs must NOT delete non-PG qdisc: %v", c)
		}
	}

	// Case 2: Host has ProxyGuard sentinel classes (`1:999` on eth0, `2:999` on ifb0) and mirred redirect -> deletes all 3 PG qdiscs!
	pgRunner := &relayUFWRunner{
		tcOut: map[string]string{
			"tc class show dev ifb0":               "class htb 2:999 root rate 1000Mbit\nclass htb 2:10 root rate 50Mbit\n",
			"tc class show dev eth0":               "class htb 1:999 root rate 1000Mbit\nclass htb 1:10 root rate 50Mbit\n",
			"tc qdisc show dev eth0":               "qdisc htb 1: root default 0x3e7\nqdisc ingress ffff: parent ffff:fff1 ----------------\n",
			"tc filter show dev eth0 parent ffff:": "filter protocol all pref 49152 u32 fh 800::800 order 2048 key ht 800 bkt 0 terminal flowid ??? action order 1: mirred (Egress Redirect to device ifb0) stolen\n",
		},
	}
	blocker.ClearManagedTCQdiscs(context.Background(), "eth0", "ifb0", true, pgRunner)
	var dels []string
	for _, c := range pgRunner.calls {
		if len(c) >= 3 && c[0] == "tc" && c[1] == "qdisc" && c[2] == "del" {
			dels = append(dels, strings.Join(c, " "))
		}
	}
	if len(dels) != 3 {
		t.Fatalf("expected 3 PG qdiscs deleted (ifb0 root, eth0 root, eth0 ingress), got: %v", dels)
	}
}
