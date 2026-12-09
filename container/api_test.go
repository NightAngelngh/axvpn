package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAPIAuthRefreshOrphanAndRestart(t *testing.T) {
	st, er := openStore(t.TempDir(), "", "dummy-admin-password")
	if er != nil {
		t.Fatal(er)
	}
	fixture := links()
	fetchFailed := false
	e := &Engine{current: fakeRunning(), preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { return fakeRunning(), nil }}
	a := &App{store: st, engine: e, sessions: map[string]Session{"test-session": {CSRF: "test-csrf", Expires: time.Now().Add(time.Hour)}}, fetch: func(context.Context, string) ([]byte, error) {
		if fetchFailed {
			return nil, errors.New("synthetic TLS failure")
		}
		return []byte(fixture), nil
	}}
	request := func(path string, body any, auth, csrf bool) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		method := "POST"
		if body == nil {
			method = "GET"
		}
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(string(b)))
		r.Header.Set("Content-Type", "application/json")
		if auth {
			r.AddCookie(&http.Cookie{Name: "axvpn", Value: "test-session"})
		}
		if csrf {
			r.Header.Set("X-CSRF-Token", "test-csrf")
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if path == "/api/select" && w.Code == 202 {
			a.mu.Lock()
			done := a.operationDone
			a.mu.Unlock()
			<-done
		}
		return w
	}
	if w := request("/api/state", nil, false, false); w.Code != 401 {
		t.Fatal("unauthorized data")
	}
	if w := request("/api/import", M{}, true, false); w.Code != 403 {
		t.Fatal("csrf accepted")
	}
	if w := request("/api/import", M{"name": "<img src=x onerror=alert(1)>", "url": "https://example.org/secret-subscription-token"}, true, true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	s := st.State.Sources[0]
	id := s.Profiles[0].ID
	if w := request("/api/select", M{"id": id}, true, true); w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	fixture = strings.ReplaceAll(fixture, "#Germany", "#Renamed")
	if w := request("/api/refresh", M{"id": s.ID}, true, true); w.Code != 200 || st.State.Active.ID != id || st.State.Sources[0].Profiles[0].ID != id {
		t.Fatal("refresh changed selection", w.Body.String())
	}
	w := request("/api/state", nil, true, false)
	for _, secret := range []string{testUUID, "dummy-password", "secret-subscription-token", "wgPrivate", "passwordHash"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("API leaked secret", secret)
		}
	}
	fixture = strings.Join(strings.Split(fixture, "\n")[1:], "\n")
	if w := request("/api/refresh", M{"id": s.ID}, true, true); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = request("/api/state", nil, true, false)
	var status M
	json.Unmarshal(w.Body.Bytes(), &status)
	if status["orphan"] != true || st.State.Active.ID != id {
		t.Fatal("removed active lost")
	}
	before, _ := json.Marshal(st.State)
	fetchFailed = true
	if w := request("/api/refresh", M{"id": s.ID}, true, true); w.Code != 400 {
		t.Fatal("fetch failure accepted")
	}
	after, _ := json.Marshal(st.State)
	if string(before) != string(after) {
		t.Fatal("failed fetch mutated state")
	}
	again, er := openStore(st.Dir, "", "")
	if er != nil || again.State.Active.ID != id || len(again.State.Sources[0].Profiles) != 5 {
		t.Fatal("restart lost selection", er)
	}
	if w := request("/api/select", M{"id": "direct"}, true, true); w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	again, er = openStore(st.Dir, "", "")
	if er != nil || again.State.Active != nil {
		t.Fatal("direct selection did not survive restart", er)
	}
}
