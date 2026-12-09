package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
)

func TestIPv6OnlyMissingRouteClassification(t *testing.T) {
	v6 := net.IPAddr{IP: net.ParseIP("2001:db8::1")}
	v6b := net.IPAddr{IP: net.ParseIP("2001:db8::2")}
	v4 := net.IPAddr{IP: net.ParseIP("192.0.2.1")}
	for _, tt := range []struct {
		name                  string
		addresses             []net.IPAddr
		lookupErr, errorRoute error
		want                  bool
	}{
		{"AAAA only, no route", []net.IPAddr{v6}, nil, syscall.ENETUNREACH, true},
		{"wrapped route error", []net.IPAddr{v6}, nil, &net.OpError{Op: "dial", Net: "udp6", Err: syscall.ENETUNREACH}, true},
		{"IPv6 disabled", []net.IPAddr{v6}, nil, syscall.EAFNOSUPPORT, true},
		{"no source address", []net.IPAddr{v6}, nil, syscall.EADDRNOTAVAIL, true},
		{"dual stack", []net.IPAddr{v6, v4}, nil, syscall.ENETUNREACH, false},
		{"IPv4 only", []net.IPAddr{v4}, nil, syscall.ENETUNREACH, false},
		{"IPv6 route present", []net.IPAddr{v6}, nil, nil, false},
		{"server refused", []net.IPAddr{v6}, nil, syscall.ECONNREFUSED, false},
		{"timeout is not absent IPv6", []net.IPAddr{v6}, nil, context.DeadlineExceeded, false},
		{"DNS failure", nil, errors.New("DNS unavailable"), syscall.ENETUNREACH, false},
		{"empty DNS", nil, nil, syscall.ENETUNREACH, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ipv6OnlyWithoutRoute(context.Background(), "test.example", func(context.Context, string) ([]net.IPAddr, error) { return tt.addresses, tt.lookupErr }, func(context.Context, net.IPAddr) error { return tt.errorRoute })
			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	calls := 0
	if ipv6OnlyWithoutRoute(context.Background(), "test.example", func(context.Context, string) ([]net.IPAddr, error) { return []net.IPAddr{v6, v6b}, nil }, func(_ context.Context, a net.IPAddr) error {
		calls++
		if a.IP.Equal(v6b.IP) {
			return nil
		}
		return syscall.ENETUNREACH
	}) || calls != 2 {
		t.Fatal("a usable second IPv6 route was ignored")
	}
	if !ipv6OnlyWithoutRoute(context.Background(), "2001:db8::1", func(context.Context, string) ([]net.IPAddr, error) { t.Fatal("literal performed DNS"); return nil, nil }, func(context.Context, net.IPAddr) error { return syscall.ENETUNREACH }) {
		t.Fatal("IPv6 literal not classified")
	}
}
