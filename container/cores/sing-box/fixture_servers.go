//go:build axvpn_fixture_servers

package main

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/vless"
)

// Test fixture only; production images contain client handlers and local probes.
func registerFixtureInbounds(r *inbound.Registry) {
	hysteria2.RegisterInbound(r)
	shadowsocks.RegisterInbound(r)
	vless.RegisterInbound(r)
	direct.RegisterInbound(r)
}
