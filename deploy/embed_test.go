package deploy_test

import (
	"strings"
	"testing"

	"proxy-guard/deploy"
)

func TestEmbeddedDeployTemplatesArePresent(t *testing.T) {
	unit := string(deploy.SystemdUnit)
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/proxy-guard run") {
		t.Fatalf("embedded proxy-guard.service missing ExecStart: %s", unit)
	}

	logrotate := string(deploy.SingBoxLogrotate)
	if !strings.Contains(logrotate, "/var/log/sing-box/access.log") || !strings.Contains(logrotate, "copytruncate") {
		t.Fatalf("embedded sing-box.logrotate missing expected directives: %s", logrotate)
	}
}
