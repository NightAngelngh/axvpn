package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func treeFixture(t *testing.T) Source {
	t.Helper()
	a, b := nativeFixture(443), nativeFixture(444)
	a["tag"] = "proxy-a"
	b["tag"] = "proxy-b"
	raw, _ := json.Marshal([]any{M{"remarks": "Авто", "outbounds": []any{a, b}, "routing": M{"balancers": []any{M{"tag": "auto", "selector": []any{"proxy-"}, "fallbackTag": "proxy-a", "strategy": M{"type": "leastLoad", "settings": M{"expected": 1}}}}}}, M{"remarks": "🇳🇱 Нидерланды", "outbounds": []any{a}}})
	ps, _, e := parseProfiles(raw, "tree")
	if e != nil || len(ps) != 3 {
		t.Fatal(e, len(ps))
	}
	return Source{ID: "tree", Name: "demo", Profiles: ps}
}

func TestStructuredOriginSurvivesNameCollision(t *testing.T) {
	s := treeFixture(t)
	// A standalone endpoint may legitimately have a name resembling a child.
	p := &s.Profiles[1]
	p.Name = "Авто · proxy-a"
	p.Aliases = nil
	p.StandaloneName = p.Name
	shown := publicSourceProfiles(s, nil)
	if len(shown) != 2 {
		t.Fatal("standalone endpoint hidden by label prefix")
	}
	if s.Profiles[2].Standalone == nil || *s.Profiles[2].Standalone {
		t.Fatal("child origin was not recorded")
	}
}

func BenchmarkInventoryProjection(b *testing.B) {
	ps, _, _ := parseProfiles([]byte(links()), "bench")
	s := Source{ID: "bench"}
	for i := 0; i < 500; i++ {
		p := ps[0]
		p.ID = fmt.Sprint(i)
		s.Profiles = append(s.Profiles, p)
	}
	a := &App{}
	a.cached(s)
	b.Run("uncached", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			publicSourceProfiles(s, nil)
		}
	})
	b.Run("cached", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			a.publicProfiles(s)
		}
	})
}
func TestGroupedInventoryPreservesIDsAndSecrets(t *testing.T) {
	s := treeFixture(t)
	before, _ := json.Marshal(s)
	childID := s.Profiles[2].ID
	shown := publicSourceProfiles(s, map[string]Health{childID: {OK: true, HTTPSms: 123}})
	if len(shown) != 2 || len(shown[0].Members) != 2 {
		t.Fatal("not grouped", len(shown))
	}
	if shown[0].ID != s.Profiles[0].ID || shown[0].Members[1].ID != childID || shown[1].ID != s.Profiles[1].ID {
		t.Fatal("grouping changed IDs")
	}
	if shown[1].Name != "🇳🇱 Нидерланды" {
		t.Fatal("standalone name lost", shown[1].Name)
	}
	if !shown[0].Members[1].Health.OK {
		t.Fatal("child health missing")
	}
	b, _ := json.Marshal(shown)
	if strings.Contains(string(b), testUUID) || strings.Contains(string(b), `"out"`) {
		t.Fatal("child secrets leaked")
	}
	after, _ := json.Marshal(s)
	if string(before) != string(after) {
		t.Fatal("projection mutated saved inventory")
	}
	if findPublicProfile(shown, childID) == nil {
		t.Fatal("nested active profile orphaned")
	}
}
func TestSelectDerivedCompositeChild(t *testing.T) {
	src := treeFixture(t)
	childID := src.Profiles[2].ID
	src.Profiles = src.Profiles[:1]
	st, e := openStore(t.TempDir(), "", "")
	if e != nil {
		t.Fatal(e)
	}
	st.State.Sources = []Source{src}
	engine := &Engine{current: fakeRunning(), preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { return fakeRunning(), nil }}
	app := &App{store: st, engine: engine, sessions: map[string]Session{"s": {CSRF: "c", Expires: time.Now().Add(time.Hour)}}}
	req := httptest.NewRequest("POST", "http://localhost/api/select", strings.NewReader(`{"id":"`+childID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "c")
	req.AddCookie(&http.Cookie{Name: "axvpn", Value: "s"})
	w := httptest.NewRecorder()
	app.ServeHTTP(w, req)
	if w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	app.mu.Lock()
	done := app.operationDone
	app.mu.Unlock()
	<-done
	if st.State.Active == nil || st.State.Active.ID != childID || len(obj(obj(st.State.Active.Out, "config"), "balance")) != 0 {
		t.Fatal("child was not selected independently", w.Body.String())
	}
	restored, e := openStore(st.Dir, "", "")
	if e != nil || restored.State.Active.ID != childID {
		t.Fatal("nested choice not persisted", e)
	}
}
