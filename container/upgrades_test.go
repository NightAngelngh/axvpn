package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockedResponse struct {
	h       http.Header
	entered chan struct{}
	release chan struct{}
}

func (w *blockedResponse) Header() http.Header { return w.h }
func (w *blockedResponse) WriteHeader(int)     {}
func (w *blockedResponse) Write(b []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(b), nil
}
func importFixture() string {
	return `{"text":"vless://11111111-1111-4111-8111-111111111111@example.com:443?security=none#fixture"}`
}
func TestImportReplyDoesNotHoldStateOrBusy(t *testing.T) {
	a := auditApp(t, &Engine{})
	w := &blockedResponse{make(http.Header), make(chan struct{}), make(chan struct{})}
	r := httptest.NewRequest("POST", "http://localhost/api/import", strings.NewReader(importFixture()))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "csrf")
	r.AddCookie(&http.Cookie{Name: "axvpn", Value: "test"})
	done := make(chan struct{})
	go func() { defer close(done); a.ServeHTTP(w, r) }()
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("import did not reply")
	}
	held := !a.mu.TryLock()
	busy := true
	if !held {
		busy = a.busy
		a.mu.Unlock()
	}
	close(w.release)
	<-done
	if held || busy {
		t.Fatalf("slow reply blocked state=%v busy=%v", held, busy)
	}
}
func TestSlowSaveKeepsReadersAvailable(t *testing.T) {
	a := auditApp(t, &Engine{})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	a.store.syncDir = func(string) error { once.Do(func() { close(entered); <-release }); return nil }
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- authedRequest(a, "POST", "/api/import", importFixture()) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("save not entered")
	}
	read := make(chan int, 1)
	go func() { read <- authedRequest(a, "GET", "/api/state", "").Code }()
	select {
	case code := <-read:
		if code != 200 {
			t.Errorf("state HTTP %d", code)
		}
	case <-time.After(time.Second):
		t.Error("reader waited for filesystem")
	}
	close(release)
	if (<-done).Code != 200 {
		t.Fatal("save failed")
	}
}
func TestAsyncImportSurvivesBrowserCancellation(t *testing.T) {
	a := auditApp(t, &Engine{})
	release := make(chan struct{})
	a.fetch = func(ctx context.Context, _ string) ([]byte, error) {
		select {
		case <-release:
			return []byte(links()), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest("POST", "http://localhost/api/import", strings.NewReader(`{"url":"https://example.com/sub"}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "csrf")
	r.Header.Set("Prefer", "respond-async")
	r.AddCookie(&http.Cookie{Name: "axvpn", Value: "test"})
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	cancel()
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	close(release)
	awaitOperation(t, a)
	if len(a.store.State.Sources) != 1 {
		t.Fatal("browser cancelled detached import")
	}
}
func TestBackupEncryptionAuthenticationAndRestore(t *testing.T) {
	a := auditApp(t, &Engine{current: liveFake()})
	profiles, _, err := parseProfiles([]byte(links()), "1234567890abcdef")
	if err != nil {
		t.Fatal(err)
	}
	state := copyState(a.store.State)
	state.Sources = []Source{{ID: "1234567890abcdef", Name: "backup fixture", URL: "https://example.com/private-fixture", Profiles: profiles}}
	encrypted, err := encryptBackup(state, "separate-backup-password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encrypted), "private-fixture") {
		t.Fatal("plaintext subscription in backup")
	}
	if _, err = decryptBackup(encrypted, "incorrect-password"); err == nil {
		t.Fatal("wrong password accepted")
	}
	bad := append([]byte{}, encrypted...)
	bad[len(bad)-1] ^= 1
	if _, err = decryptBackup(bad, "separate-backup-password"); err == nil {
		t.Fatal("tampering accepted")
	}
	body, _ := json.Marshal(M{"password": "separate-backup-password", "backup": base64.StdEncoding.EncodeToString(encrypted)})
	w := authedRequest(a, "POST", "/api/backup/restore", string(body))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if a.actualExit() != "blocked" || !a.store.RecoveryRequired || !a.store.State.RecoveryPending || !a.store.Password("admin") || len(a.store.State.Sources) != 1 {
		t.Fatal("unsafe restore or password changed")
	}
	reopened, err := openStore(a.store.Dir, "", "ignored")
	if err != nil || !reopened.RecoveryRequired {
		t.Fatal("restart lost recovery gate", err)
	}
}
func TestDataMountValidation(t *testing.T) {
	root := "1 0 8:1 / / rw - ext4 /dev/root rw\n"
	for _, tc := range []struct {
		name, info string
		ok         bool
	}{{"missing", root, false}, {"persistent", root + "2 1 8:1 /disk /data rw - ext4 /dev/root rw", true}, {"RAM", root + "2 1 0:2 / /data rw - tmpfs tmpfs rw", false}, {"readonly", root + "2 1 8:1 /disk /data ro - ext4 /dev/root ro", false}, {"nested", root + "2 1 0:2 / /mnt rw - tmpfs tmpfs rw\n3 2 8:1 /disk /mnt/data rw - ext4 /dev/root rw", true}} {
		t.Run(tc.name, func(t *testing.T) {
			target := "/data"
			if tc.name == "nested" {
				target = "/mnt/data"
			}
			err := validateDataMount(target, tc.info)
			if (err == nil) != tc.ok {
				t.Fatal(err)
			}
		})
	}
}
func TestRollbackUsesBoundedContext(t *testing.T) {
	old := Profile{ID: "old", Supported: true}
	next := Profile{ID: "next", Supported: true}
	starts := 0
	e := &Engine{current: liveFake(), currentProfile: &old, preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { starts++; return liveFake(), nil }}
	bounded := false
	e.checkHook = func(ctx context.Context, _ int, _ string) error {
		if starts == 1 {
			return errors.New("new channel failed")
		}
		if _, ok := ctx.Deadline(); ok {
			bounded = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return errors.New("unbounded rollback")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := e.switchContext(ctx, next, func() error { t.Fatal("failed channel persisted"); return nil })
	if err == nil || !bounded || time.Since(started) > 500*time.Millisecond || e.running() {
		t.Fatal("rollback exceeded operation budget", err, time.Since(started))
	}
}
func TestActiveProbeReusesProcessAndRejectsChangedGeneration(t *testing.T) {
	p := Profile{ID: "active", Host: "127.0.0.1", Port: 1, Supported: true}
	e := &Engine{current: liveFake(), currentProfile: &p, checkHook: func(context.Context, int, string) error { return nil }}
	h := e.ProbeDetailedContext(context.Background(), p)
	if !h.OK || h.Scope != "active" {
		t.Fatal("active process not reused", h)
	}
	e.checkHook = func(context.Context, int, string) error { e.setCurrent(nil, &p); return nil }
	h = e.ProbeDetailedContext(context.Background(), p)
	if h.OK || h.Code != "channel_changed" {
		t.Fatal("stale result accepted", h)
	}
}
func TestHealthzMissingStoreDoesNotResetCredentials(t *testing.T) {
	a := &App{engine: &Engine{}, startup: &StartupStatus{Phase: "blocked", Code: "data_mount", Message: "mount missing"}}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "http://localhost/api/healthz", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "data_mount") {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "http://localhost/api/login", strings.NewReader(`{"password":"admin"}`))
	a.ServeHTTP(w, r)
	if w.Code != 503 || a.store != nil {
		t.Fatal("missing mount created credentials")
	}
}
func TestTwoHundredSwitchesPreserveSelection(t *testing.T) {
	a := auditApp(t, &Engine{current: liveFake(), preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { return liveFake(), nil }})
	for i := 0; i < 200; i++ {
		p := Profile{ID: "one", Name: "One", Supported: true}
		if i%2 != 0 {
			p.ID = "two"
		}
		done := make(chan struct{})
		a.busy = true
		a.selectProfile(p, done)
		if a.store.State.Active == nil || a.store.State.Active.ID != p.ID || a.busy {
			t.Fatal("switch persistence", i)
		}
	}
	disk, err := openStore(a.store.Dir, "", "admin")
	if err != nil || disk.State.Active.ID != "two" {
		t.Fatal("restart selection", err)
	}
}
func TestFinishingOldReplyCannotClearNewOperation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	a := auditApp(t, &Engine{preflightHook: func(Profile) error { close(entered); <-release; return errors.New("fixture cancellation") }})
	w := &blockedResponse{make(http.Header), make(chan struct{}), make(chan struct{})}
	r := httptest.NewRequest("POST", "http://localhost/api/import", strings.NewReader(importFixture()))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "csrf")
	r.AddCookie(&http.Cookie{Name: "axvpn", Value: "test"})
	old := make(chan struct{})
	go func() { defer close(old); a.ServeHTTP(w, r) }()
	<-w.entered
	a.mu.Lock()
	id := a.store.State.Sources[0].Profiles[0].ID
	a.mu.Unlock()
	response := authedRequest(a, "POST", "/api/select", `{"id":"`+id+`"}`)
	if response.Code != 202 {
		close(w.release)
		close(release)
		t.Fatal(response.Code)
	}
	<-entered
	close(w.release)
	<-old
	a.mu.Lock()
	busy := a.busy
	a.mu.Unlock()
	close(release)
	awaitOperation(t, a)
	if !busy {
		t.Fatal("old reply cleared ownership of new operation")
	}
}
