//go:build !axvpn_fixture_servers

package main

import "github.com/sagernet/sing-box/adapter/inbound"

func registerFixtureInbounds(*inbound.Registry) {}
