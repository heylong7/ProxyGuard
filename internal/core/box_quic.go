//go:build with_quic

package core

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/hysteria2"
)

func registerHysteria2Inbound(registry *inbound.Registry) {
	hysteria2.RegisterInbound(registry)
}
