package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testUUID = "00000000-0000-4000-8000-000000000001"

func links() string {
	return "vless://" + testUUID + "@example.org:443?security=reality&sni=example.org&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "&sid=abcd&flow=xtls-rprx-vision#Germany\n" + "vless://" + testUUID + "@example.org:443?security=tls&type=ws&path=%2Fvpn&host=example.org#WS\n" + "hy2://dummy-password@example.org:443?sni=example.org&obfs=salamander&obfs-password=dummy-obfs#HY2\nss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:dummy-password")) + "@example.org:8388#SS\ntrojan://dummy-password@example.org:443#Trojan\ntuic://" + testUUID + ":dummy-password@example.org:443#TUIC"
}
func TestImportIdentityAndDuplicates(t *testing.T) {
	ps, d, e := parseProfiles([]byte(links()+"\n"+strings.Split(links(), "\n")[0]), "source")
	if e != nil || len(ps) != 6 || d != 1 {
		t.Fatalf("%v %d %d", e, len(ps), d)
	}
	for _, p := range ps {
		if !p.Supported {
			t.Fatal(p.Reason)
		}
	}
	renamed := strings.ReplaceAll(links(), "#Germany", "#new-name")
	next, _, _ := parseProfiles([]byte(renamed), "source")
	if ps[0].ID != next[0].ID {
		t.Fatal("rename changed identity")
	}
	other, _, _ := parseProfiles([]byte(renamed), "other")
	if ps[0].ID == other[0].ID {
		t.Fatal("sources collide")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(links()))
	p2, _, e := parseProfiles([]byte(encoded), "source")
	if e != nil || len(p2) != 6 {
		t.Fatal(e)
	}
}
func TestUntrustedAndUnsupported(t *testing.T) {
	for _, s := range []string{"vless://" + testUUID + "@example.org:443?security=tls&allowInsecure=1#bad", "vless://" + testUUID + "@example.org:443?security=reality&type=xhttp#bad", "hy2://pass@example.org?mport=443-500#bad", "ss://YWVzLTEyOC1nY206cGFzcw@example.org:8388?plugin=evil#bad", "unknown://secret@example.org#bad"} {
		p, _, e := parseProfiles([]byte(s), "s")
		if e != nil || len(p) != 1 || p[0].Supported || p[0].Out != nil {
			t.Fatalf("accepted %q", s)
		}
	}
	if _, _, e := parseProfiles(bytes.Repeat([]byte("x"), maxImport+1), "s"); e == nil {
		t.Fatal("size accepted")
	}
	if _, _, e := parseProfiles([]byte(`{"outbounds":[{"type":"vless","server":"example.org","server_port":443,"uuid":"`+testUUID+`","tls":{"enabled":true,"server_name":"example.org","certificate_path":"/data/master.key"}}]}`), "s"); e != nil {
		t.Fatal(e)
	}
	ps, _, _ := parseProfiles([]byte(`{"outbounds":[{"type":"trojan","server":"example.org","server_port":443,"password":"dummy","tls":{"enabled":true,"server_name":"example.org"},"disabled":true}]}`), "s")
	if ps[0].Supported {
		t.Fatal("disabled accepted")
	}
}
func TestProviderRoutesNotImported(t *testing.T) {
	p, _, e := parseProfiles([]byte(`{"route":{"final":"direct"},"inbounds":[{"type":"tun"}],"outbounds":[{"type":"trojan","tag":"safe","server":"example.org","server_port":443,"password":"dummy","tls":{"enabled":true,"server_name":"example.org"}},{"type":"direct"}]}`), "s")
	if e != nil || len(p) != 1 || !p[0].Supported {
		t.Fatal(e, p)
	}
	c, _ := json.Marshal(compileConfig(&p[0], 2080, false))
	if bytes.Contains(c, []byte("tun")) || bytes.Contains(c, []byte(`"final":"direct"`)) {
		t.Fatal("imported provider routing")
	}
}
func TestEncryptedStoreRestart(t *testing.T) {
	dir := t.TempDir()
	s, e := openStore(dir, "", "dummy-admin-password")
	if e != nil {
		t.Fatal(e)
	}
	ps, _, _ := parseProfiles([]byte(links()), "s")
	s.State.Sources = []Source{{ID: "s", URL: "https://example.org/private-token", Profiles: ps}}
	s.State.Active = &ps[0]
	if e = s.Save(); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.enc"))
	for _, secret := range []string{"dummy-password", testUUID, "private-token"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("secret persisted plaintext")
		}
	}
	again, e := openStore(dir, "", "")
	if e != nil || again.State.Active.ID != ps[0].ID || !again.Password("dummy-admin-password") || again.Password("wrong") {
		t.Fatal("restart/password failed", e)
	}
	b[30] ^= 1
	os.WriteFile(filepath.Join(dir, "state.enc"), b, 0600)
	recovered, e := openStore(dir, "", "")
	if e != nil || !recovered.RecoveryRequired || recovered.Warning == "" {
		t.Fatal("damaged primary must recover with warning and require manual activation", e)
	}
	backup, _ := os.ReadFile(filepath.Join(dir, "state.prev"))
	backup[30] ^= 1
	os.WriteFile(filepath.Join(dir, "state.prev"), backup, 0600)
	if _, e = openStore(dir, "", ""); e == nil {
		t.Fatal("tampering in both generations accepted")
	}
}
func fakeRunning() *Running { r := &Running{done: make(chan struct{})}; close(r.done); return r }
func TestSwitchRollbackAndCommit(t *testing.T) {
	ps, _, _ := parseProfiles([]byte(links()), "s")
	old := ps[0]
	candidate := ps[1]
	starts := 0
	engine := &Engine{currentProfile: &old, current: fakeRunning(), preflightHook: func(Profile) error { return nil }, launchHook: func(p *Profile) (*Running, error) {
		starts++
		if p.ID == candidate.ID {
			return nil, errors.New("injected startup failure")
		}
		return fakeRunning(), nil
	}}
	saved := false
	if engine.Switch(candidate, func() error { saved = true; return nil }) == nil || saved || engine.currentProfile.ID != old.ID || starts != 2 {
		t.Fatal("no rollback")
	}
	engine.launchHook = func(*Profile) (*Running, error) { return fakeRunning(), nil }
	if engine.Switch(candidate, func() error { return errors.New("disk full") }) == nil || engine.currentProfile.ID != old.ID {
		t.Fatal("no disk failure rollback")
	}
	if e := engine.Switch(candidate, func() error { saved = true; return nil }); e != nil || !saved || engine.currentProfile.ID != candidate.ID {
		t.Fatal("commit failed", e)
	}
	engine.preflightHook = func(Profile) error { return errors.New("check failed") }
	last := engine.current
	if engine.Switch(old, func() error { return nil }) == nil || engine.current != last {
		t.Fatal("preflight changed active")
	}
}
func TestPublicAddressFiltering(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "::1", "::ffff:192.168.1.1", "169.254.169.254", "100.64.1.1", "198.18.0.1", "64:ff9b::7f00:1"} {
		if publicIP(s) {
			t.Fatal("SSRF", s)
		}
	}
	if !publicIP("1.1.1.1") {
		t.Fatal("public rejected")
	}
}
