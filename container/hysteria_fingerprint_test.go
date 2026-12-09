package main

import (
	"strings"
	"testing"
)

func TestQUICFingerprintNormalizationPreservesStoredProfile(t *testing.T) {
	for _, protocol := range []string{"hysteria2", "tuic", "vless"} {
		t.Run(protocol, func(t *testing.T) {
			storedTLS := M{"enabled": true, "server_name": "sni.example.org", "alpn": []string{"h3"}, "utls": M{"enabled": true, "fingerprint": "firefox"}}
			p := Profile{ID: "stable-existing-id", Protocol: protocol, Out: M{"type": protocol, "tls": storedTLS}}
			config := compileConfig(&p, 2080, false)
			out := config["outbounds"].([]any)[0].(map[string]any)
			tls := obj(out, "tls")
			if (tls["utls"] != nil) != (protocol == "vless") {
				t.Fatal("incorrect TCP/QUIC fingerprint handling")
			}
			if tls["enabled"] != true || tls["insecure"] == true || str(tls, "server_name") != "sni.example.org" {
				t.Fatal("TLS verification or SNI changed")
			}
			if storedTLS["utls"] == nil || p.ID != "stable-existing-id" {
				t.Fatal("stored profile mutated")
			}
		})
	}
}

func TestQUICDiagnosticDoesNotBlameReality(t *testing.T) {
	for _, test := range []struct{ log, want string }{
		{"unsupported usage for uTLS", "Конфигурация QUIC"},
		{"tls: certificate signed by unknown authority", "недоверенным"},
		{"x509: certificate is valid for example.org, not other.org", "не соответствует SNI"},
		{"tls: handshake failure", "TLS/QUIC"},
		{"timeout: no recent network activity", "UDP"},
	} {
		got := diagnostic(test.log, "hysteria2")
		if !strings.Contains(got, test.want) || strings.Contains(got, "REALITY") {
			t.Fatal(got)
		}
	}
}
