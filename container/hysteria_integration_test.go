package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Uses a generated, explicitly trusted local certificate; verification is never
// disabled. Certificate paths/PEM roots are test fixtures, not subscription fields.
func TestNativeHysteria2TCPUDP(t *testing.T) {
	e := testEngine(t)
	dir := t.TempDir()
	if er := ensureTLS(dir); er != nil {
		t.Fatal(er)
	}
	cert, er := os.ReadFile(filepath.Join(dir, "panel.crt"))
	if er != nil {
		t.Fatal(er)
	}
	port, _ := freePort()
	hp, _ := freePort()
	serverCfg := M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": port, "users": []any{M{"password": "dummy-hy2-password"}}, "obfs": M{"type": "salamander", "password": "dummy-obfs"}, "tls": M{"enabled": true, "certificate_path": filepath.Join(dir, "panel.crt"), "key_path": filepath.Join(dir, "panel.key")}}, M{"type": "http", "listen": "127.0.0.1", "listen_port": hp}}, "outbounds": []any{M{"type": "direct", "tag": "direct"}}}
	server := startTestCore(t, e, serverCfg, hp)
	_ = server
	target, er := net.Listen("tcp", "127.0.0.1:0")
	if er != nil {
		t.Fatal(er)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hy2-tcp-ok") })}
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
	cp, _ := freePort()
	cu, _ := freePort()
	cfg := M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "http", "listen": "127.0.0.1", "listen_port": cp}, M{"type": "direct", "listen": "127.0.0.1", "listen_port": cu, "network": "udp", "override_address": "127.0.0.1", "override_port": udp.LocalAddr().(*net.UDPAddr).Port}}, "outbounds": []any{M{"type": "hysteria2", "tag": "exit", "server": "127.0.0.1", "server_port": port, "password": "dummy-hy2-password", "obfs": M{"type": "salamander", "password": "dummy-obfs"}, "tls": M{"enabled": true, "server_name": "localhost", "certificate": []string{string(cert)}}}}, "route": M{"final": "exit"}}
	// Normalize an Xray-style TCP fingerprint, then exercise verified QUIC.
	out := cfg["outbounds"].([]any)[0].(map[string]any)
	obj(out, "tls")["utls"] = M{"enabled": true, "fingerprint": "firefox"}
	normalized := compileConfig(&Profile{Protocol: "hysteria2", Out: out}, cp, false)
	cfg["outbounds"] = normalized["outbounds"]
	client := startTestCore(t, e, cfg, cp)
	body, er := proxyGET(cp, "http://"+target.Addr().String()+"/")
	if er != nil || body != "hy2-tcp-ok" {
		t.Fatal("HY2 TCP failed", er, client.logs.text(), server.logs.text())
	}
	u, er := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", cu))
	if er != nil {
		t.Fatal(er)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(8 * time.Second))
	u.Write([]byte("hy2-udp-ok"))
	b := make([]byte, 128)
	n, er := u.Read(b)
	if er != nil || string(b[:n]) != "hy2-udp-ok" {
		t.Fatal("HY2 UDP failed", er, client.logs.text(), server.logs.text())
	}
	t.Log("Real Hysteria2 + Salamander + verified TLS: TCP and UDP succeeded")
}
