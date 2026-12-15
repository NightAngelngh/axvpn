package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

type cachedInventory struct{ profiles, public []Profile }

func (a *App) context() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

// The validated graph is rebuilt only after import/refresh, not on every poll.
// Outbound secrets remain in the private graph; the public graph has none.
func (a *App) cached(s Source) cachedInventory {
	if a.cache == nil {
		a.cache = map[string]cachedInventory{}
	}
	if v, ok := a.cache[s.ID]; ok {
		return v
	}
	v := cachedInventory{sourceInventory(s), publicSourceProfiles(s, nil)}
	a.cache[s.ID] = v
	return v
}
func (a *App) inventory(s Source) []Profile { return a.cached(s).profiles }
func overlayHealth(ps []Profile, health map[string]Health) []Profile {
	out := make([]Profile, len(ps))
	for i, p := range ps {
		out[i] = p
		if h, ok := health[p.ID]; ok {
			x := h
			out[i].Health = &x
		}
		if len(p.Members) > 0 {
			out[i].Members = overlayHealth(p.Members, health)
		}
	}
	return out
}
func (a *App) publicProfiles(s Source) []Profile { return overlayHealth(a.cached(s).public, a.health) }

func (a *App) cancelChecks() {
	a.mu.Lock()
	if a.checkCancel != nil {
		a.checkCancel()
	}
	a.mu.Unlock()
}
func (a *App) startChecks(w http.ResponseWriter, id string) {
	a.mu.Lock()
	if a.checking || a.busy || !a.controlReady() {
		a.mu.Unlock()
		respond(w, 409, M{"error": "Проверка, запуск или переключение уже выполняется"})
		return
	}
	ps := []Profile{}
	seen := map[string]bool{}
	for _, src := range a.store.State.Sources {
		for _, p := range a.inventory(src) {
			if p.Supported && (id == "" || id == p.ID) && !seen[p.ID] {
				ps = append(ps, p)
				seen[p.ID] = true
			}
		}
	}
	if len(ps) == 0 {
		a.mu.Unlock()
		fail(w, errors.New("Нет доступных профилей для проверки"))
		return
	}
	ctx, cancel := context.WithTimeout(a.context(), 10*time.Minute)
	done := make(chan struct{})
	a.checkCancel = cancel
	a.checkDone = done
	a.checking = true
	a.checkSummary = CheckSummary{State: "running", Total: len(ps), Remaining: len(ps), Started: time.Now().UTC().Format(time.RFC3339)}
	a.mu.Unlock()
	go func() {
		defer func() {
			a.mu.Lock()
			a.checking = false
			a.job = ""
			a.checkCancel = nil
			a.checkSummary.Finished = time.Now().UTC().Format(time.RFC3339)
			a.checkSummary.State = "completed"
			if ctx.Err() == context.DeadlineExceeded {
				a.checkSummary.State = "timeout"
			} else if ctx.Err() != nil {
				a.checkSummary.State = "cancelled"
			}
			close(done)
			a.mu.Unlock()
			cancel()
		}()
		for i, p := range ps {
			if ctx.Err() != nil {
				return
			}
			a.mu.Lock()
			a.job = fmt.Sprintf("Проверка %d из %d", i+1, len(ps))
			a.mu.Unlock()
			h := a.engine.ProbeDetailedContext(ctx, p)
			if ctx.Err() != nil {
				return
			}
			a.mu.Lock()
			if a.health == nil {
				a.health = map[string]Health{}
			}
			if len(a.health) >= 4096 {
				a.health = map[string]Health{}
			}
			a.health[p.ID] = h
			a.healthRevision++
			a.checkSummary.Completed++
			a.checkSummary.Remaining--
			if h.OK {
				a.checkSummary.Passed++
			} else {
				a.checkSummary.Failed++
			}
			a.mu.Unlock()
		}
	}()
	respond(w, 202, M{"ok": true})
}

func (a *App) selectProfile(p Profile, done chan struct{}) {
	ctx, cancel := context.WithTimeout(a.context(), 2*time.Minute)
	defer cancel()
	var err error
	defer func() {
		a.mu.Lock()
		if err != nil {
			a.lastError = err.Error()
			a.channel = ChannelStatus{State: "unknown", Error: err.Error()}
		} else {
			a.lastError = ""
			a.store.RecoveryRequired = false
			a.channel = ChannelStatus{State: "healthy", Checked: time.Now().UTC().Format(time.RFC3339)}
		}
		a.busy = false
		a.operation = OperationStatus{}
		close(done)
		a.mu.Unlock()
	}()
	for !a.controlMu.TryLock() {
		select {
		case <-ctx.Done():
			err = errors.New("Истёк срок ожидания переключения")
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer a.controlMu.Unlock()
	a.mu.Lock()
	checks := a.checkDone
	a.mu.Unlock()
	if checks != nil {
		select {
		case <-checks:
		case <-ctx.Done():
			err = errors.New("Не удалось завершить предыдущую проверку вовремя")
			return
		}
	}
	err = a.engine.switchContext(ctx, p, func() error {
		return a.commitState(func(s *State) error {
			s.RecoveryPending = false
			if p.ID == "direct" {
				s.Active = nil
			} else {
				x := p
				s.Active = &x
			}
			return nil
		})
	})
	if err != nil {
		a.event("switch_failed", err.Error())
	} else {
		a.event("switch_ready", "Выбранный выход запущен и сохранён")
	}
}

type ChannelStatus struct {
	State     string `json:"state"`
	Checked   string `json:"checked,omitempty"`
	Error     string `json:"error,omitempty"`
	Failures  int    `json:"failures"`
	NextRetry string `json:"nextRetry,omitempty"`
}

func failureMode(s string) string {
	if s == "direct" || s == "reconnect" {
		return s
	}
	return "block"
}

var errBusy = errors.New("Дождитесь завершения текущей операции")

func (a *App) setFailureMode(mode string) error {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return errBusy
	}
	a.busy = true
	if a.monitorCancel != nil {
		a.monitorCancel()
	}
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.busy = false; a.mu.Unlock() }()
	a.controlMu.Lock()
	defer a.controlMu.Unlock()
	err := a.commitState(func(s *State) error { s.FailureMode = mode; return nil })
	a.mu.Lock()
	selected := a.store.State.Active
	status := a.channel
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if selected != nil && (a.actualExit() == "direct" || status.State == "blocked" || status.State == "direct" || status.State == "reconnecting") {
		if mode != "direct" {
			a.closeExit()
			status.State = "blocked"
			status.Error = "Выход закрыт до ручного восстановления VPN"
			if mode == "reconnect" {
				status.State = "reconnecting"
				status.Error = "Выход закрыт до восстановления VPN"
			}
		}
		status.NextRetry = ""
		a.setChannel(status)
	}
	return nil
}
func (a *App) actualExit() string {
	r, p := a.engine.snapshot()
	if r == nil || !r.alive.Load() {
		return "blocked"
	}
	if p == nil || p.ID == "direct" {
		return "direct"
	}
	return "vpn"
}

func (a *App) monitor(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	a.monitorStep(ctx, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			a.monitorStep(ctx, now)
		}
	}
}

// A successful response from either independent HTTPS target proves the active
// channel. Failure requires both targets, three consecutive rounds. This checks
// the existing process on port 2080, never a substitute candidate process.
func (a *App) activeHealthy(ctx context.Context) bool {
	if !a.engine.running() || (a.engine.Tunnel && !tunnelReady()) {
		return false
	}
	_, _, err := a.engine.checkTargets(ctx, 2080)
	return err == nil
}

func (a *App) monitorStep(parent context.Context, now time.Time) {
	if !a.controlMu.TryLock() {
		return
	}
	defer a.controlMu.Unlock()
	a.mu.Lock()
	if a.store == nil || !a.controlReady() || a.busy || a.store.RecoveryRequired {
		a.mu.Unlock()
		return
	}
	if a.engine.Tunnel && !guardReady() {
		a.mu.Unlock()
		_ = quarantineForwarding()
		a.closeExit()
		a.mu.Lock()
		if a.startup != nil {
			a.startup.Ready = false
			a.startup.Code = "guard_lost"
			a.startup.Message = "Защитные маршруты изменились. Выход закрыт; требуется проверка и перезапуск контейнера"
		}
		a.channel = ChannelStatus{State: "blocked", Error: "Защитные маршруты недоступны; forwarding закрыт"}
		a.mu.Unlock()
		a.event("guard_lost", "Проверка ядра обнаружила изменение защитных маршрутов; транзит закрыт")
		return
	}
	selected := a.store.State.Active
	mode := failureMode(a.store.State.FailureMode)
	status := a.channel
	actual := a.actualExit()
	failed := selected != nil && (status.State == "blocked" || status.State == "reconnecting" || status.State == "direct")
	budget := 35 * time.Second
	if failed {
		budget = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	a.monitorCancel = cancel
	a.mu.Unlock()
	defer func() { cancel(); a.mu.Lock(); a.monitorCancel = nil; a.mu.Unlock() }()
	if selected == nil && !a.engine.running() {
		r, err := a.engine.launchContext(ctx, nil)
		a.engine.setCurrent(r, nil)
		if err != nil {
			a.setChannel(ChannelStatus{State: "blocked", Error: "Прямой выход не запущен; повторим запуск"})
			return
		}
	}
	if failed {
		// "Block" waits for an explicit retry; it must not silently reconnect.
		if mode == "block" {
			a.closeExit()
			a.setChannel(ChannelStatus{State: "blocked", Checked: status.Checked, Error: "VPN недоступен. Выход заблокирован", Failures: status.Failures})
			return
		}
		if mode == "direct" && actual != "direct" {
			a.closeExit()
			r, err := a.engine.launchContext(ctx, nil)
			if ctx.Err() != nil {
				r.Stop()
				return
			}
			a.engine.setCurrent(r, nil)
			if err != nil {
				a.setChannel(ChannelStatus{State: "blocked", Error: "Прямой выход не запущен", Failures: status.Failures})
				return
			}
			status.State = "direct"
			status.NextRetry = now.Add(30 * time.Second).UTC().Format(time.RFC3339)
			a.setChannel(status)
			return
		}
		if mode == "reconnect" && actual == "direct" {
			a.closeExit()
		}
		if t, err := time.Parse(time.RFC3339, status.NextRetry); err == nil && now.Before(t) {
			return
		}
		// A candidate is tried without disrupting a working direct fallback.
		// Recovery preserves State.Active: it is the desired VPN, never the fallback.
		if ctx.Err() != nil {
			return
		}
		err := a.engine.switchContext(ctx, *selected, func() error { return nil })
		if err == nil {
			a.setChannel(ChannelStatus{State: "healthy", Checked: time.Now().UTC().Format(time.RFC3339)})
			return
		}
		if ctx.Err() != nil && (ctx.Err() != context.DeadlineExceeded || parent.Err() != nil) {
			return
		}
		status.Failures++
		delay := retryDelay(status.Failures - 4)
		status.State = "reconnecting"
		if a.actualExit() == "direct" {
			status.State = "direct"
		}
		status.Error = "VPN не восстановлен; следующая попытка по таймеру"
		status.NextRetry = time.Now().Add(delay).UTC().Format(time.RFC3339)
		a.setChannel(status)
		return
	}
	ok := a.activeHealthy(ctx)
	if ctx.Err() != nil && (ctx.Err() != context.DeadlineExceeded || parent.Err() != nil) {
		return
	}
	status.Checked = time.Now().UTC().Format(time.RFC3339)
	if ok {
		a.setChannel(ChannelStatus{State: "healthy", Checked: status.Checked})
		return
	}
	status.Failures++
	status.State = "suspect"
	status.Error = "HTTPS через действующий выход не прошёл; повторная проверка"
	if status.Failures < 3 {
		a.setChannel(status)
		return
	}
	if selected == nil {
		status.Failures = 3
		status.Error = "Прямой интернет недоступен; ожидаем восстановления сети"
		a.setChannel(status)
		return
	}
	// Close the broken VPN before any policy action. The forwarding guard remains
	// installed; absent TUN is a blackhole, never a kernel direct route.
	a.cancelChecks()
	a.closeExit()
	status.NextRetry = ""
	status.State = "blocked"
	if mode == "direct" {
		status.State = "direct"
		status.Error = "VPN недоступен; включается прямой выход без VPN"
	} else if mode == "reconnect" {
		status.State = "reconnecting"
		status.Error = "VPN недоступен; выход закрыт до переподключения"
	} else {
		status.Error = "VPN недоступен. Выход заблокирован"
	}
	a.setChannel(status)
}
func retryDelay(n int) time.Duration {
	if n < 0 {
		n = 0
	}
	if n > 4 {
		n = 4
	}
	d := 30 * time.Second * time.Duration(1<<n)
	if d > 5*time.Minute {
		return 5 * time.Minute
	}
	return d
}
func (a *App) closeExit()                 { r, p := a.engine.snapshot(); r.Stop(); a.engine.setCurrent(nil, p) }
func (a *App) setChannel(s ChannelStatus) { a.mu.Lock(); a.channel = s; a.mu.Unlock() }
