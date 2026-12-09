package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// UDP connect selects a local route without sending a packet. This only
// establishes local IPv6 route availability, not remote server reachability.
func ipv6RouteError(ctx context.Context, address net.IPAddr) error {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp6", net.JoinHostPort(address.String(), "443"))
	if err == nil {
		c.Close()
	}
	return err
}

func localIPv6Unavailable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENETDOWN)
}

func missingIPv6Route(parent context.Context, host string) bool {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	return ipv6OnlyWithoutRoute(ctx, host, net.DefaultResolver.LookupIPAddr, ipv6RouteError)
}

func ipv6OnlyWithoutRoute(ctx context.Context, host string, lookup func(context.Context, string) ([]net.IPAddr, error), route func(context.Context, net.IPAddr) error) bool {
	var addresses []net.IPAddr
	if ip := net.ParseIP(host); ip != nil {
		addresses = []net.IPAddr{{IP: ip}}
	} else {
		var err error
		addresses, err = lookup(ctx, host)
		if err != nil {
			return false
		} // DNS failure does not establish missing IPv6.
	}
	if len(addresses) == 0 || len(addresses) > 32 {
		return false
	}
	for _, address := range addresses {
		if address.IP.To4() != nil {
			return false
		} // IPv4 remains a usable alternative.
		if address.IP.To16() == nil {
			return false
		}
	}
	for _, address := range addresses {
		if !localIPv6Unavailable(route(ctx, address)) {
			return false
		}
	}
	return true
}
