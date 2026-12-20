//go:build !with_quic

package core

import "github.com/sagernet/sing-box/adapter/inbound"

func registerHysteria2Inbound(_ *inbound.Registry) {}
