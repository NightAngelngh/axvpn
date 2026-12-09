package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func liveFake() *Running { r := fakeRunning(); r.alive.Store(true); return r }
func auditApp(t *testing.T, e *Engine) *App {
	t.Helper()
	s, err := openStore(t.TempDir(), "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	return &App{store: s, engine: e, sessions: map[string]Session{"test": {CSRF: "csrf", Expires: time.Now().Add(time.Hour)}}}
}
func authedRequest(a *App, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", "csrf")
	r.AddCookie(&http.Cookie{Name: "axvpn", Value: "test"})
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}
func awaitOperation(t *testing.T, a *App) {
	t.Helper()
	a.mu.Lock()
	done := a.operationDone
	a.mu.Unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("switch did not finish")
	}
}

func TestCommittedSaveDoesNotRollBackMemory(t *testing.T) {
	s, err := openStore(t.TempDir(), "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.syncDir = func(string) error {
		calls++
		if calls == 2 {
			return errors.New("synthetic post-rename directory sync error")
		}
		return nil
	}
	s.State.Active = &Profile{ID: "committed", Name: "Synthetic"}
	if err = s.Save(); err != nil {
		t.Fatal("a committed selection must not be rolled back", err)
	}
	if calls != 2 || s.Warning == "" {
		t.Fatal("missing durability warning")
	}
	disk, err := openStore(s.Dir, "", "admin")
	if err != nil || disk.State.Active.ID != s.State.Active.ID {
		t.Fatal("memory and disk diverged", err)
	}
}
func TestRecoveryGenerationAndMissingKey(t *testing.T) {
	s, err := openStore(t.TempDir(), "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	s.State.Active = &Profile{ID: "known", Name: "Previous"}
	if err = s.Save(); err != nil {
		t.Fatal(err)
	}
	s.State.Active = &Profile{ID: "latest", Name: "Latest"}
	if err = s.Save(); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(s.Dir, "state.enc"), []byte("damaged"), 0600)
	recovered, err := openStore(s.Dir, "", "admin")
	if err != nil || recovered.State.Active.ID != "known" || !recovered.RecoveryRequired {
		t.Fatal("backup recovery", err)
	}
	checked := false
	a := &App{store: recovered, engine: &Engine{checkHook: func(context.Context, int, string) error { checked = true; return nil }}}
	a.monitorStep(context.Background(), time.Now())
	if checked || a.engine.running() {
		t.Fatal("recovery opened a channel")
	}
	if err = recovered.ChangePassword("changed-password"); err != nil {
		t.Fatal(err)
	}
	restarted, err := openStore(s.Dir, "", "admin")
	if err != nil || !restarted.RecoveryRequired {
		t.Fatal("saving other settings cleared recovery activation requirement", err)
	}
	os.Remove(filepath.Join(s.Dir, "master.key"))
	if _, err = openStore(s.Dir, "", "admin"); err == nil {
		t.Fatal("lost key was silently replaced")
	}
	if _, err = os.Stat(filepath.Join(s.Dir, "master.key")); !os.IsNotExist(err) {
		t.Fatal("replacement key created")
	}
}
func TestStateAndTrafficRespondDuringAsyncSwitch(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	e := &Engine{current: liveFake(), preflightHook: func(Profile) error { close(entered); <-release; return errors.New("synthetic preflight failure") }}
	a := auditApp(t, e)
	w := authedRequest(a, "POST", "/api/select", `{"id":"direct"}`)
	if w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	<-entered
	defer func() { close(release); awaitOperation(t, a) }()
	for _, path := range []string{"/api/state", "/api/traffic"} {
		done := make(chan int, 1)
		go func() { done <- authedRequest(a, "GET", path, "").Code }()
		select {
		case code := <-done:
			if code != 200 {
				t.Fatal(code)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("panel blocked by switch", path)
		}
	}
}
func TestManualSelectionCancelsCheckQueue(t *testing.T) {
	entered, canceled := make(chan struct{}), make(chan struct{})
	e := &Engine{current: liveFake(), preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { return liveFake(), nil }, probeHook: func(ctx context.Context, _ Profile) Health {
		close(entered)
		<-ctx.Done()
		close(canceled)
		return Health{}
	}}
	a := auditApp(t, e)
	ps, _, _ := parseProfiles([]byte(links()), "test")
	a.store.State.Sources = []Source{{ID: "test", Profiles: ps}}
	if w := authedRequest(a, "POST", "/api/check", `{}`); w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	<-entered
	if w := authedRequest(a, "POST", "/api/select", `{"id":"direct"}`); w.Code != 202 {
		t.Fatal("manual select blocked by queue", w.Body.String())
	}
	awaitOperation(t, a)
	select {
	case <-canceled:
	default:
		t.Fatal("candidate was not canceled")
	}
	if a.checking || a.busy || len(a.health) != 0 {
		t.Fatal("canceled candidate changed health or job remained busy")
	}
}
func TestHTTPSCheckCancellationClosesStalledConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	accepted := make(chan struct{})
	go func() {
		defer close(done)
		c, err := listener.Accept()
		if err != nil {
			return
		}
		close(accepted)
		defer c.Close()
		b := make([]byte, 4096)
		for {
			if _, err = c.Read(b); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err = httpsViaContext(ctx, listener.Addr().(*net.TCPAddr).Port, "https://example.org/"); err == nil {
		t.Fatal("stalled CONNECT accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancellation did not interrupt HTTPS I/O")
	}
	listener.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("local test connection was not accepted", err)
	}
	<-done
}
func TestFailurePoliciesAndDesiredSelection(t *testing.T) {
	for _, mode := range []string{"block", "direct", "reconnect"} {
		t.Run(mode, func(t *testing.T) {
			p := Profile{ID: "wanted-vpn", Name: "VPN", Protocol: "vless", Supported: true}
			healthy := false
			checks := 0
			starts := 0
			e := &Engine{current: liveFake(), currentProfile: &p, healthURL: "https://example.org/", checkHook: func(context.Context, int, string) error {
				checks++
				if healthy {
					return nil
				}
				return errors.New("synthetic outage")
			}, preflightHook: func(Profile) error {
				if healthy {
					return nil
				}
				return errors.New("candidate unavailable")
			}, launchHook: func(*Profile) (*Running, error) { starts++; return liveFake(), nil }}
			a := auditApp(t, e)
			a.store.State.Active = &p
			a.store.State.FailureMode = mode
			if err := a.store.Save(); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			for i := 0; i < 2; i++ {
				a.monitorStep(context.Background(), now)
				if a.actualExit() != "vpn" {
					t.Fatal("reacted before confirmation")
				}
			}
			a.monitorStep(context.Background(), now)
			if checks != 6 || a.actualExit() != "blocked" {
				t.Fatal("expected both targets and three failed rounds", checks, a.actualExit())
			}
			a.monitorStep(context.Background(), now)
			switch mode {
			case "block":
				healthy = true
				a.monitorStep(context.Background(), now.Add(time.Hour))
				if starts != 0 || a.actualExit() != "blocked" {
					t.Fatal("block mode reconnected")
				}
			case "direct":
				if a.actualExit() != "direct" || starts != 1 {
					t.Fatal("explicit direct fallback not started")
				}
				healthy = true
				a.monitorStep(context.Background(), now.Add(time.Hour))
				if a.actualExit() != "vpn" {
					t.Fatal("failed to return from direct fallback")
				}
			case "reconnect":
				if a.actualExit() != "blocked" || starts != 0 {
					t.Fatal("reconnect leaked direct")
				}
				healthy = true
				a.monitorStep(context.Background(), now.Add(time.Hour))
				if a.actualExit() != "vpn" {
					t.Fatal("reconnect failed")
				}
			}
			disk, err := openStore(a.store.Dir, "", "admin")
			if err != nil || disk.State.Active.ID != p.ID || a.store.State.Active.ID != p.ID {
				t.Fatal("fallback overwrote desired VPN", err)
			}
		})
	}
}
func TestIndependentHealthTargetAndPolicyPersistence(t *testing.T) {
	p := Profile{ID: "vpn", Supported: true}
	calls := 0
	e := &Engine{current: liveFake(), currentProfile: &p, healthURL: "https://example.org/", checkHook: func(context.Context, int, string) error {
		calls++
		if calls%2 == 1 {
			return errors.New("one target down")
		}
		return nil
	}}
	a := auditApp(t, e)
	a.store.State.Active = &p
	a.monitorStep(context.Background(), time.Now())
	if a.channel.State != "healthy" || a.channel.Failures != 0 {
		t.Fatal("one unavailable target declared VPN failure")
	}
	if w := authedRequest(a, "POST", "/api/failure-mode", `{"mode":"direct"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	disk, err := openStore(a.store.Dir, "", "admin")
	if err != nil || disk.State.FailureMode != "direct" || disk.State.Active.ID != p.ID {
		t.Fatal("mode/selection persistence", err)
	}
	if w := authedRequest(a, "POST", "/api/failure-mode", `{"mode":"anything"}`); w.Code != 400 {
		t.Fatal("unknown policy accepted")
	}
}
func TestRollbackChecksRestoredChannel(t *testing.T) {
	old := Profile{ID: "old", Supported: true}
	next := Profile{ID: "new", Supported: true}
	checks := 0
	e := &Engine{current: liveFake(), currentProfile: &old, preflightHook: func(Profile) error { return nil }, launchHook: func(*Profile) (*Running, error) { return liveFake(), nil }, checkHook: func(context.Context, int, string) error {
		checks++
		return errors.New("new and restored channels both failed")
	}}
	if err := e.Switch(next, func() error { t.Fatal("unhealthy choice committed"); return nil }); err == nil || e.running() || checks != 4 {
		t.Fatal("rollback was advertised as healthy", err, checks)
	}
}
func TestPinnedDialTriesOtherVettedAddresses(t *testing.T) {
	calls := []string{}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	c, err := dialPinned(context.Background(), []string{"2606:4700::1111", "1.1.1.1"}, func(_ context.Context, address string) (net.Conn, error) {
		calls = append(calls, address)
		if len(calls) == 1 {
			return nil, errors.New("synthetic IPv6 route failure")
		}
		return left, nil
	})
	if err != nil || c != left || len(calls) != 2 || calls[1] != "1.1.1.1:443" {
		t.Fatal("working A record ignored", err, calls)
	}
}

func TestChangingFallbackPolicyClosesDirectImmediately(t *testing.T) {
	p := Profile{ID: "vpn", Supported: true}
	a := auditApp(t, &Engine{current: liveFake()})
	a.store.State.Active = &p
	a.channel = ChannelStatus{State: "direct"}
	if err := a.setFailureMode("block"); err != nil {
		t.Fatal(err)
	}
	if a.actualExit() != "blocked" || a.channel.State != "blocked" || a.store.State.Active.ID != p.ID {
		t.Fatal("direct fallback survived block acknowledgement")
	}
}
func TestExplicitDirectRecoversAfterInternetOutage(t *testing.T) {
	healthy := false
	starts := 0
	e := &Engine{current: liveFake(), checkHook: func(context.Context, int, string) error {
		if healthy {
			return nil
		}
		return errors.New("ISP unavailable")
	}, launchHook: func(*Profile) (*Running, error) { starts++; return liveFake(), nil }}
	a := auditApp(t, e)
	for i := 0; i < 4; i++ {
		a.monitorStep(context.Background(), time.Now())
	}
	if !e.running() {
		t.Fatal("explicit direct was disabled by ISP outage")
	}
	r, _ := e.snapshot()
	r.alive.Store(false)
	healthy = true
	a.monitorStep(context.Background(), time.Now())
	if starts != 1 || !e.running() || a.channel.State != "healthy" {
		t.Fatal("explicit direct did not restart/recover")
	}
}
