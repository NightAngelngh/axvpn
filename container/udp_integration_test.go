package main

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func dnsFixture(t *testing.T) string {
	t.Helper()
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, addr, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			reply := append([]byte{}, b[:n]...)
			reply[2] |= 0x80
			reply[3] = 0x80
			binary.BigEndian.PutUint16(reply[6:8], 1)
			reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 34)
			u.WriteTo(reply, addr)
		}
	}()
	return u.LocalAddr().String()
}
func TestNativeMixedUDPHealth(t *testing.T) {
	e := testEngine(t)
	port, _ := freePort()
	startTestCore(t, e, compileConfig(nil, port, false), port)
	if _, err := udpDNSVia(context.Background(), port, dnsFixture(t)); err != nil {
		t.Fatal("mixed UDP health failed", err)
	}
}
func TestNativeHysteriaUDPHealth(t *testing.T) {
	e := testEngine(t)
	dir := t.TempDir()
	if err := ensureTLS(dir); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "panel.crt"))
	if err != nil {
		t.Fatal(err)
	}
	serverPort, _ := freePort()
	hp, _ := freePort()
	startTestCore(t, e, M{"log": M{"level": "error"}, "inbounds": []any{M{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": serverPort, "users": []any{M{"password": "test-password-only"}}, "tls": M{"enabled": true, "certificate_path": filepath.Join(dir, "panel.crt"), "key_path": filepath.Join(dir, "panel.key")}}, M{"type": "http", "listen": "127.0.0.1", "listen_port": hp}}, "outbounds": []any{M{"type": "direct"}}}, hp)
	p := Profile{Protocol: "hysteria2", Out: M{"type": "hysteria2", "server": "127.0.0.1", "server_port": serverPort, "password": "test-password-only", "tls": M{"enabled": true, "server_name": "localhost", "certificate": []string{string(cert)}}}}
	cp, _ := freePort()
	startTestCore(t, e, compileConfig(&p, cp, false), cp)
	if _, err := udpDNSVia(context.Background(), cp, dnsFixture(t)); err != nil {
		t.Fatal("UDP health through verified Hysteria2 failed", err)
	}
}
