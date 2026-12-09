// Minimal registration around the pinned, unmodified official sing-box core.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("AxVPN sing-box v1.14.8 (minimal registry)")
		return
	}
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	command := os.Args[1]
	if command != "run" && command != "check" {
		os.Exit(2)
	}
	flags := flag.NewFlagSet("sing-box", flag.ExitOnError)
	path := flags.String("c", "", "local JSON")
	flags.Parse(os.Args[2:])
	ir, or := inbound.NewRegistry(), outbound.NewRegistry()
	tun.RegisterInbound(ir)
	http.RegisterInbound(ir)
	socks.RegisterInbound(ir)
	direct.RegisterInbound(ir)
	hysteria2.RegisterInbound(ir)
	shadowsocks.RegisterInbound(ir)
	vless.RegisterInbound(ir)
	direct.RegisterOutbound(or)
	block.RegisterOutbound(or)
	socks.RegisterOutbound(or)
	hysteria2.RegisterOutbound(or)
	tuic.RegisterOutbound(or)
	shadowsocks.RegisterOutbound(or)
	vless.RegisterOutbound(or)
	vmess.RegisterOutbound(or)
	trojan.RegisterOutbound(or)
	dr := dns.NewTransportRegistry()
	local.RegisterTransport(dr)
	ctx := box.Context(context.Background(), ir, or, endpoint.NewRegistry(), dr, boxservice.NewRegistry(), certificate.NewRegistry())
	ctx, cancel := context.WithCancel(service.ExtendContext(ctx))
	defer cancel()
	raw, e := os.ReadFile(*path)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	opts, e := json.UnmarshalExtendedContext[option.Options](ctx, raw)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	instance, e := box.New(box.Options{Context: ctx, Options: opts})
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	defer instance.Close()
	if command == "check" {
		return
	}
	if e = instance.Start(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
}
