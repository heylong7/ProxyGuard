package ops

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"proxy-guard/internal/blocker"
	"proxy-guard/internal/config"
	"proxy-guard/internal/sys"
)

// ParseRelaySpec parses a concise CLI relay specification of the form
// "<name>=<ip1>[,<ip2>...][:exclusive]".
func ParseRelaySpec(spec string) (config.RelayConfig, error) {
	namePart, rhs, ok := strings.Cut(strings.TrimSpace(spec), "=")
	if !ok {
		return config.RelayConfig{}, fmt.Errorf("invalid relay spec %q: expected <name>=<ip1,ip2>[:exclusive]", spec)
	}
	name := strings.TrimSpace(namePart)
	if name == "" {
		return config.RelayConfig{}, errors.New("relay name must not be empty")
	}

	rhs = strings.TrimSpace(rhs)
	exclusive := false
	lowerRHS := strings.ToLower(rhs)
	if strings.HasSuffix(lowerRHS, ":exclusive") {
		exclusive = true
		rhs = strings.TrimSpace(rhs[:len(rhs)-len(":exclusive")])
	} else if strings.HasSuffix(lowerRHS, ":shared") {
		rhs = strings.TrimSpace(rhs[:len(rhs)-len(":shared")])
	}

	ips, err := NormalizeIPList(rhs)
	if err != nil {
		return config.RelayConfig{}, err
	}
	return config.RelayConfig{
		Name:      name,
		IPs:       ips,
		Exclusive: exclusive,
	}, nil
}

func NormalizeIPList(csv string) ([]string, error) {
	var ips []string
	seen := make(map[netip.Addr]struct{})
	for _, token := range strings.Split(csv, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", token, err)
		}
		addr = addr.Unmap()
		if _, dup := seen[addr]; !dup {
			seen[addr] = struct{}{}
			ips = append(ips, addr.String())
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("at least one valid relay IP is required")
	}
	return ips, nil
}

// UpsertRelay adds or updates a relay entry in config.yaml and optionally syncs
// `pg-relay` UFW allow rules on proxy_ports (never calling `ufw enable` or touching ssh_port).
func UpsertRelay(ctx context.Context, configPath string, relay config.RelayConfig, syncUFW bool, runner sys.CommandRunner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return err
	}

	name := strings.TrimSpace(relay.Name)
	if name == "" {
		return errors.New("relay name must not be empty")
	}
	ips, err := NormalizeIPList(strings.Join(relay.IPs, ","))
	if err != nil {
		return err
	}
	relay.Name = name
	relay.IPs = ips

	var removedOldIPs []string
	replaced := false
	for i, existing := range cfg.Relays {
		if strings.TrimSpace(existing.Name) == name {
			for _, oldIP := range existing.IPs {
				if !slices.Contains(ips, oldIP) {
					removedOldIPs = append(removedOldIPs, oldIP)
				}
			}
			cfg.Relays[i] = relay
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Relays = append(cfg.Relays, relay)
	}

	if err := config.SaveFile(configPath, cfg); err != nil {
		return err
	}

	if syncUFW {
		if len(removedOldIPs) > 0 {
			if err := blocker.RemoveRelayIPsFromUFW(ctx, cfg, removedOldIPs, runner); err != nil {
				return err
			}
		}
		if err := blocker.AllowRelayIPs(ctx, cfg, relay.IPs, runner); err != nil {
			return err
		}
	}
	return nil
}

// RemoveRelay deletes a relay by name from config.yaml and optionally removes
// its `pg-relay` UFW allow rules from proxy_ports.
func RemoveRelay(ctx context.Context, configPath, name string, syncUFW bool, runner sys.CommandRunner) (config.RelayConfig, error) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	cfg, err := config.LoadFile(configPath)
	if err != nil {
		return config.RelayConfig{}, err
	}

	target := strings.TrimSpace(name)
	idx := -1
	var removed config.RelayConfig
	for i, r := range cfg.Relays {
		if strings.TrimSpace(r.Name) == target {
			idx = i
			removed = r
			break
		}
	}
	if idx == -1 {
		return config.RelayConfig{}, fmt.Errorf("relay %q not found", target)
	}

	if syncUFW && len(removed.IPs) > 0 {
		if err := blocker.RemoveRelayIPsFromUFW(ctx, cfg, removed.IPs, runner); err != nil {
			return config.RelayConfig{}, err
		}
	}

	cfg.Relays = append(cfg.Relays[:idx], cfg.Relays[idx+1:]...)
	if err := config.SaveFile(configPath, cfg); err != nil {
		return config.RelayConfig{}, err
	}
	return removed, nil
}
