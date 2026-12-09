package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

func publicIP(s string) bool {
	a, e := netip.ParseAddr(s)
	if e != nil {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/23", "64:ff9b::/96", "64:ff9b:1::/48"} {
		if netip.MustParsePrefix(s).Contains(a) {
			return false
		}
	}
	return true
}
func fetchSubscription(ctx context.Context, raw string) ([]byte, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Port() != "" && u.Port() != "443" {
		return nil, errors.New("Нужен HTTPS URL на порту 443 без логина и фрагмента")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Resolve, validate every answer, then pin the TCP destination. No env proxy,
	// redirects, compressed bodies, local addresses or DNS-rebinding window.
	ips, e := net.DefaultResolver.LookupHost(ctx, u.Hostname())
	if e != nil || len(ips) == 0 {
		return nil, errors.New("DNS подписки: адрес не найден")
	}
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, errors.New("Подписки с локальных/служебных адресов запрещены")
		}
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}, DisableCompression: true, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32768, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialPinned(ctx, ips, func(ctx context.Context, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", address)
		})
	}}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	// Do not advertise a core here: some providers omit Xray-only records for
	// sing-box clients. Inventory the complete response and show incompatibilities.
	req.Header.Set("User-Agent", "AxVPN/0.1")
	req.Header.Set("Accept-Encoding", "identity")
	r, e := cl.Do(req)
	if e != nil {
		return nil, errors.New("Подписка: ошибка TLS/соединения или тайм-аут")
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, errors.New("Подписка: сервер вернул ошибку HTTP; проверьте URL/токен")
	}
	if r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
		return nil, errors.New("Сжатые HTTP-ответы не принимаются")
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, maxImport+1))
	if e != nil {
		return nil, errors.New("Подписка: ответ не прочитан")
	}
	if len(b) > maxImport {
		return nil, errors.New("Лимит подписки 2 МиБ")
	}
	return b, nil
}

// Try vetted A/AAAA answers within one budget, never resolving the name again.
// A broken IPv6 route must not hide a working IPv4 subscription endpoint.
func dialPinned(parent context.Context, ips []string, dial func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		c, err := dial(ctx, net.JoinHostPort(ip, "443"))
		if err == nil {
			return c, nil
		}
	}
	return nil, errors.New("Ни один проверенный адрес подписки не доступен")
}
