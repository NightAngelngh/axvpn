package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	bin := os.Getenv("AXVPN_TEST_CORE")
	if bin == "" {
		t.Skip("set AXVPN_TEST_CORE to official sing-box binary")
	}
	return &Engine{Binary: bin, Runtime: t.TempDir(), healthURL: "https://www.gstatic.com/generate_204"}
}
func startTestCore(t *testing.T, e *Engine, c M, port int) *Running {
	t.Helper()
	for _, raw := range arr(c, "inbounds") {
		in, _ := raw.(M)
		typ := str(in, "type")
		if typ != "http" && typ != "mixed" && typ != "tun" {
			if fixture := os.Getenv("AXVPN_TEST_SERVER_CORE"); fixture != "" {
				e = &Engine{Binary: fixture, Runtime: e.Runtime, healthURL: e.healthURL}
			}
			break
		}
	}
	r, err := e.Start(c, port)
	if err != nil {
		t.Fatal(err, e.lastFailure)
	}
	t.Cleanup(r.Stop)
	return r
}
func TestNativeGeneratedConfigurations(t *testing.T) {
	e := testEngine(t)
	ps, _, err := parseProfiles([]byte(links()), "s")
	if err != nil {
		t.Fatal(err)
	}
	vm := `{"v":"2","ps":"VMess WS","add":"example.org","port":"443","id":"` + testUUID + `","aid":"0","net":"ws","type":"none","host":"example.org","path":"/vpn","tls":"tls"}`
	more, _, err := parseProfiles([]byte("vmess://"+base64.StdEncoding.EncodeToString([]byte(vm))), "s")
	if err != nil || !more[0].Supported {
		t.Fatal("vmess import", err)
	}
	ps = append(ps, more...)
	for _, p := range ps {
		t.Run(p.Protocol+"-"+p.Name, func(t *testing.T) {
			if er := e.Validate(compileConfig(&p, 2080, true)); er != nil {
				t.Fatal(er)
			}
		})
	}
	if er := e.Validate(compileConfig(nil, 2080, true)); er != nil {
		t.Fatal(er)
	}
}
func proxyGET(port int, target string) (string, error) {
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if e != nil {
		return "", e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target, strings.TrimPrefix(target, "http://"))
	r, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	return string(b), e
}
func TestNativeHTTPSProbeAndSwitch(t *testing.T) {
	if os.Getenv("AXVPN_TEST_NETWORK") != "1" {
		t.Skip("set AXVPN_TEST_NETWORK=1 for public HTTPS test")
	}
	e := testEngine(t)
	port, _ := freePort()
	hp, _ := freePort()
	r := startTestCore(t, e, M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port, "method": "aes-128-gcm", "password": "dummy-local-password"}, M{"type": "http", "listen": "127.0.0.1", "listen_port": hp}}, "outbounds": []any{M{"type": "direct", "tag": "direct"}}}, hp)
	_ = r
	p := Profile{ID: "local-test", Name: "local-test", Protocol: "shadowsocks", Host: "127.0.0.1", Port: port, Supported: true, Out: M{"type": "shadowsocks", "server": "127.0.0.1", "server_port": port, "method": "aes-128-gcm", "password": "dummy-local-password"}}
	h := e.Probe(p)
	if !h.OK || !h.TCPok {
		t.Fatalf("probe failed %+v", h)
	}
	e.current, _ = e.launch(nil)
	defer e.Cleanup()
	committed := false
	if er := e.Switch(p, func() error { committed = true; return nil }); er != nil || !committed {
		t.Fatal("switch failed", er)
	}
	t.Logf("HTTPS through SS: %d ms; TCP separately: %d ms; activation committed", h.HTTPSms, h.TCPms)
}
