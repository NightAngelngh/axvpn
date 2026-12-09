package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPrivateSubscriptionDiagnostic(t *testing.T) {
	path := os.Getenv("AXVPN_PRIVATE_SUBSCRIPTION")
	if path == "" {
		t.Skip("optional local private subscription")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	ps, dups, e := parseProfiles(raw, "diagnostic")
	if e != nil {
		t.Fatal(e)
	}
	supported, composite := 0, 0
	for _, p := range ps {
		if p.Supported && os.Getenv("AXVPN_TEST_CORE") != "" {
			e := (&Engine{Binary: os.Getenv("AXVPN_TEST_CORE"), XrayBinary: os.Getenv("AXVPN_TEST_XRAY"), Runtime: t.TempDir()}).validateProfile(&p, 2080, false)
			if e != nil {
				t.Fatalf("core rejected %s: %v", p.Kind, e)
			}
		}
		if !p.Supported {
			t.Logf("Недоступен: %s — %s", p.Name, p.Reason)
		}
		if p.Supported {
			supported++
		}
		if p.Protocol == "xray-composite" || len(obj(obj(p.Out, "config"), "balance")) > 0 {
			composite++
		}
	}
	t.Logf("profiles=%d supported=%d composite=%d duplicates=%d", len(ps), supported, composite, dups)
	if composite == 0 || supported == 0 {
		t.Fatal("expected endpoints and composite records")
	}
}

func TestPasswordChangeAndPersistence(t *testing.T) {
	s, e := openStore(t.TempDir(), "", "")
	if e != nil || !s.Password("admin") {
		t.Fatal("default password", e)
	}
	a := &App{store: s, engine: &Engine{}, sessions: map[string]Session{"one": {CSRF: "csrf", Expires: time.Now().Add(time.Hour)}, "two": {Expires: time.Now().Add(time.Hour)}}}
	request := func(body string, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://localhost/api/password", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "axvpn", Value: "one"})
		if csrf {
			r.Header.Set("X-CSRF-Token", "csrf")
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request(`{"current":"admin","password":"new-secret"}`, false); w.Code != 403 {
		t.Fatal("CSRF accepted")
	}
	if w := request(`{"current":"wrong","password":"new-secret"}`, true); w.Code != 400 {
		t.Fatal("current password ignored")
	}
	if w := request(`{"current":"admin","password":"abc"}`, true); w.Code != 400 {
		t.Fatal("short password accepted")
	}
	if w := request(`{"current":"admin","password":"new-secret"}`, true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if s.Password("admin") || !s.Password("new-secret") || len(a.sessions) != 1 {
		t.Fatal("password/session change failed")
	}
	again, e := openStore(s.Dir, "", "")
	if e != nil || !again.Password("new-secret") {
		t.Fatal("restart reset password", e)
	}
	old := s.State.PasswordHash
	s.Dir = t.TempDir() + "/missing"
	if s.ChangePassword("another-secret") == nil || s.State.PasswordHash != old {
		t.Fatal("failed persistence changed password")
	}
}

func TestTrafficParsing(t *testing.T) {
	d, u, ok := parseTraffic("Inter-| Receive | Transmit\n veth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n axvpn0: 1234 1 0 0 0 0 0 0 5678 2 0 0 0 0 0 0\n")
	if !ok || d != 1234 || u != 5678 {
		t.Fatal(d, u, ok)
	}
	for _, bad := range []string{"", "axvpn0: 3", "axvpn0: x 1 0 0 0 0 0 0 4 1 0 0 0 0 0 0"} {
		if _, _, ok := parseTraffic(bad); ok {
			t.Fatal("invalid counters accepted")
		}
	}
}

func TestDirectDefaultAndInterruptedWrite(t *testing.T) {
	s, e := openStore(t.TempDir(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	if s.State.Active != nil {
		t.Fatal("fresh store must start direct")
	}
	c := compileConfig(nil, 2080, false)
	out := arr(c, "outbounds")[0].(M)
	if str(out, "type") != "direct" {
		t.Fatal("default is not direct")
	}
	// A power loss before rename may leave a partial temporary file. It must
	// never replace the last committed authenticated state on the next start.
	if e = os.WriteFile(s.Dir+"/state.enc.new", []byte("partial write"), 0600); e != nil {
		t.Fatal(e)
	}
	again, e := openStore(s.Dir, "", "")
	if e != nil || !again.Password("admin") || again.State.Active != nil {
		t.Fatal("interrupted write lost committed data", e)
	}
}

func TestCompositeAndDuplicateNames(t *testing.T) {
	base := M{"protocol": "hysteria", "settings": M{"version": 2}, "streamSettings": M{"finalmask": M{"quicParams": M{"debug": false, "congestion": "bbr"}}}}
	if !xrayHysteriaBBR(base) {
		t.Fatal("known QUIC BBR setting not recognized")
	}
	obj(obj(base, "streamSettings"), "finalmask")["tcp"] = []any{M{"type": "fragment"}}
	if xrayHysteriaBBR(base) {
		t.Fatal("fragment accepted as QUIC BBR")
	}
	raw := `[{"remarks":"Авто","routing":{"balancers":[{"tag":"auto"}]},"outbounds":[{"type":"trojan","tag":"proxy","server":"example.org","server_port":443,"password":"dummy","tls":{"enabled":true,"server_name":"example.org"}}]},{"remarks":"Обходы белых списков","routing":{"balancers":[{"tag":"auto"}]},"outbounds":[{"type":"trojan","tag":"proxy","server":"example.org","server_port":443,"password":"dummy","tls":{"enabled":true,"server_name":"example.org"}}]}]`
	ps, dups, e := parseProfiles([]byte(raw), "s")
	if e != nil || len(ps) != 2 || dups != 2 {
		t.Fatal(e, len(ps), dups)
	}
	if ps[0].Supported || ps[0].Out != nil || ps[0].Kind != "Составной профиль Xray" {
		t.Fatal("composite falsely supported")
	}
	if len(ps[0].Aliases) != 1 || ps[0].Aliases[0] != "Обходы белых списков" || len(ps[1].Aliases) != 1 {
		t.Fatal("duplicate title lost")
	}
	for _, st := range []M{{"network": "xhttp"}, {"network": "ws", "finalmask": M{"tcp": []any{M{"type": "fragment"}}}}} {
		if _, e := xrayOut(M{"protocol": "vless", "streamSettings": st}); e == nil {
			t.Fatal("unsupported Xray transport accepted")
		}
	}
}
