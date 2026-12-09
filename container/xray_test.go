package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

func nativeFixture(port int) M {
	return M{"protocol": "vless", "tag": "proxy-one", "settings": M{"vnext": []any{M{"address": "127.0.0.1", "port": port, "users": []any{M{"id": testUUID, "encryption": "none"}}}}}, "streamSettings": M{"network": "xhttp", "security": "none", "xhttpSettings": M{"path": "/ax-test", "mode": "packet-up", "extra": M{"noSSEHeader": true, "xPaddingBytes": "100-200", "xmux": M{"maxConcurrency": "2-4"}}}}}
}
func TestXrayImportAndIsolation(t *testing.T) {
	out := nativeFixture(443)
	raw, _ := json.Marshal(M{"remarks": "XHTTP", "dns": M{"servers": []string{"evil.invalid"}}, "inbounds": []any{M{"port": 22}}, "outbounds": []any{out}, "routing": M{"rules": []any{M{"outboundTag": "direct"}}}})
	ps, _, e := parseProfiles(raw, "s")
	if e != nil || len(ps) != 1 || !ps[0].Supported || str(ps[0].Out, "type") != "xray" {
		t.Fatal(e, ps)
	}
	if ps[0].Kind != "VLESS · XHTTP · Xray" {
		t.Fatal("XHTTP mislabeled", ps[0].Kind)
	}
	localHop := arr(compileConfig(&ps[0], 2080, true), "outbounds")[0].(M)
	if str(localHop, "bind_interface") != "lo" || str(localHop, "server") != "127.0.0.1" {
		t.Fatal("TUN SOCKS hop must stay on loopback")
	}
	c, _ := json.Marshal(compileXray(&ps[0], 2090))
	if containsAny(string(c), "evil.invalid", "\"port\":22", "\"outboundTag\":\"direct\"") {
		t.Fatal("provider policy imported")
	}
	uri := "vless://" + testUUID + "@example.org:443?security=reality&type=xhttp&mode=packet-up&sni=example.org&fp=chrome&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "&sid=abcd&path=%2Fax-test#XHTTP"
	ps, _, e = parseProfiles([]byte(uri), "s")
	if e != nil || !ps[0].Supported {
		t.Fatal(e, ps)
	}
	for _, unsafe := range []M{{"downloadSettings": M{"sockopt": M{"dialerProxy": "direct"}}}, {"extra": M{"downloadSettings": M{"tlsSettings": M{"keyLog": "/data/master.key"}}}}} {
		v := nativeFixture(443)
		obj(v, "streamSettings")["xhttpSettings"] = unsafe
		if _, e = xraySingle(v); e == nil {
			t.Fatal("unsafe XHTTP accepted")
		}
	}
	v := nativeFixture(443)
	obj(v, "streamSettings")["security"] = "tls"
	obj(v, "streamSettings")["tlsSettings"] = M{"serverName": "example.org", "allowInsecure": true}
	if _, e = xraySingle(v); e == nil {
		t.Fatal("insecure TLS accepted")
	}
}

func TestXrayCompositeStablePolicy(t *testing.T) {
	a, b := nativeFixture(443), nativeFixture(444)
	a["tag"] = "proxy-a"
	b["tag"] = "proxy-b"
	v := M{"remarks": "Auto", "outbounds": []any{a, b, M{"protocol": "freedom", "tag": "direct"}}, "routing": M{"script": "must not execute", "balancers": []any{M{"tag": "auto", "selector": []any{"proxy-"}, "fallbackTag": "proxy-a", "strategy": M{"type": "leastLoad", "settings": M{"expected": 1, "maxRTT": "5s", "costs": []any{M{"match": "proxy-", "value": 3}}}}}}, "rules": []any{M{"domain": []any{"geoip:private"}, "outboundTag": "direct"}}}}
	raw, _ := json.Marshal(v)
	var id string
	for i := 0; i < 25; i++ {
		ps, _, e := parseProfiles(raw, "s")
		if e != nil || !ps[0].Supported || str(ps[0].Out, "type") != "xray" {
			t.Fatal(e, ps)
		}
		if id != "" && id != ps[0].ID {
			t.Fatal("unstable composite identity")
		}
		id = ps[0].ID
		c, _ := json.Marshal(compileXray(&ps[0], 2090))
		if containsAny(string(c), "must not execute", "geoip:private", "\"protocol\":\"freedom\"") {
			t.Fatal("provider routing escaped")
		}
		if os.Getenv("AXVPN_TEST_XRAY") != "" {
			e := testEngine(t)
			e.XrayBinary = os.Getenv("AXVPN_TEST_XRAY")
			if er := e.checkXray(&ps[0], 2090); er != nil {
				t.Fatal(er)
			}
		}
	}
}
func containsAny(s string, vs ...string) bool {
	for _, v := range vs {
		for i := 0; i+len(v) <= len(s); i++ {
			if s[i:i+len(v)] == v {
				return true
			}
		}
	}
	return false
}

func TestNativeXHTTPTCPUDPAndChildFailure(t *testing.T) {
	e := testEngine(t)
	e.XrayBinary = os.Getenv("AXVPN_TEST_XRAY")
	if e.XrayBinary == "" {
		t.Skip("AXVPN_TEST_XRAY")
	}
	port, _ := freePort()
	serverConfig := M{"log": M{"loglevel": "debug"}, "inbounds": []any{M{"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": M{"clients": []any{M{"id": testUUID}}, "decryption": "none"}, "streamSettings": M{"network": "xhttp", "security": "none", "xhttpSettings": M{"path": "/ax-test", "mode": "packet-up"}}}}, "outbounds": []any{M{"protocol": "freedom", "tag": "direct", "settings": M{"finalRules": []any{M{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}}}}
	serverFile, er := e.configFile(serverConfig)
	if er != nil {
		t.Fatal(er)
	}
	server := &Running{done: make(chan struct{})}
	server.cmd = exec.Command(e.XrayBinary, "run", "-c", serverFile)
	server.cmd.Stdout = &server.logs
	server.cmd.Stderr = &server.logs
	if er = server.cmd.Start(); er != nil {
		t.Fatal(er)
	}
	server.alive.Store(true)
	go func() { _ = server.cmd.Wait(); server.alive.Store(false); close(server.done) }()
	defer server.Stop()
	defer os.Remove(serverFile)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	target, er := net.Listen("tcp", "127.0.0.1:0")
	if er != nil {
		t.Fatal(er)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "xhttp-tcp-ok") })}
	go srv.Serve(target)
	defer srv.Close()
	udp, er := net.ListenPacket("udp", "127.0.0.1:0")
	if er != nil {
		t.Fatal(er)
	}
	defer udp.Close()
	go func() {
		b := make([]byte, 128)
		for {
			n, a, e := udp.ReadFrom(b)
			if e != nil {
				return
			}
			udp.WriteTo(b[:n], a)
		}
	}()
	wrapper, er := xraySingle(nativeFixture(port))
	if er != nil {
		t.Fatal(er)
	}
	p := Profile{Supported: true, Protocol: "vless", Out: wrapper}
	cp, _ := freePort()
	client, er := e.startProfile(&p, cp, false)
	if er != nil {
		t.Fatal(er)
	}
	defer client.Stop()
	body, er := proxyGET(cp, "http://"+target.Addr().String()+"/")
	if er != nil || body != "xhttp-tcp-ok" {
		t.Fatal("XHTTP TCP", er, client.logs.text(), client.aux[0].logs.text(), server.logs.text())
	}
	// Exercise the same sing-box -> SOCKS UDP -> Xray -> VLESS/XHTTP path used by TUN.
	childPort := client.aux[0].localPort
	up, _ := freePort()
	hp, _ := freePort()
	uc := M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "http", "listen": "127.0.0.1", "listen_port": hp}, M{"type": "direct", "listen": "127.0.0.1", "listen_port": up, "network": "udp", "override_address": "127.0.0.1", "override_port": udp.LocalAddr().(*net.UDPAddr).Port}}, "outbounds": []any{M{"type": "socks", "tag": "exit", "server": "127.0.0.1", "server_port": childPort, "version": "5"}}, "route": M{"final": "exit"}}
	uclient := startTestCore(t, e, uc, hp)
	_ = uclient
	u, er := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", up))
	if er != nil {
		t.Fatal(er)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(8 * time.Second))
	u.Write([]byte("xhttp-udp-ok"))
	buf := make([]byte, 128)
	n, er := u.Read(buf)
	if er != nil || string(buf[:n]) != "xhttp-udp-ok" {
		t.Fatal("XHTTP UDP", er, client.logs.text(), client.aux[0].logs.text(), server.logs.text())
	}
	client.aux[0].Stop()
	select {
	case <-client.done:
	case <-time.After(5 * time.Second):
		t.Fatal("sing-box survived failed Xray")
	}
	if os.Getenv("AXVPN_TEST_NETWORK") == "1" {
		h := e.Probe(p)
		if !h.OK {
			t.Fatalf("verified HTTPS through XHTTP: %+v", h)
		}
		e.current, er = e.launch(nil)
		if er != nil {
			t.Fatal(er)
		}
		defer e.Cleanup()
		committed := false
		if er = e.Switch(p, func() error { committed = true; return nil }); er != nil || !committed {
			t.Fatal("XHTTP activation", er)
		}
		if er = e.Switch(p, func() error { return errors.New("synthetic write failure") }); er == nil || e.current == nil || !e.current.alive.Load() || !e.current.aux[0].alive.Load() {
			t.Fatal("XHTTP storage-failure rollback", er)
		}
		t.Logf("Verified HTTPS through XHTTP %d ms; activation and real paired-process rollback passed", h.HTTPSms)
	}
	t.Log("Real VLESS/XHTTP packet-up TCP and UDP succeeded; Xray failure closed companion")
}
