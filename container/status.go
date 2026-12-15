package main

import (
	"net/http"
	"runtime"
	"strconv"
	"time"
)

type CheckSummary struct {
	State     string `json:"state"`
	Total     int    `json:"total"`
	Completed int    `json:"completed"`
	Passed    int    `json:"passed"`
	Failed    int    `json:"failed"`
	Remaining int    `json:"remaining"`
	Started   string `json:"started,omitempty"`
	Finished  string `json:"finished,omitempty"`
}

func (a *App) statusLocked(session Session) M {
	var active *Profile
	activeMembers := 0
	if a.store.State.Active != nil {
		v := publicProfile(*a.store.State.Active)
		for _, s := range a.store.State.Sources {
			if shown := findPublicProfile(a.cached(s).public, v.ID); shown != nil {
				v.Name = shown.Name
				activeMembers = len(shown.Members)
				break
			}
		}
		v.Members = nil
		active = &v
	}
	orphan := active != nil
	if active != nil {
		for _, s := range a.store.State.Sources {
			if findPublicProfile(a.cached(s).public, active.ID) != nil {
				orphan = false
				break
			}
		}
	}
	m := M{"active": active, "orphan": orphan, "running": a.engine.running(), "busy": a.busy, "job": a.job, "csrf": session.CSRF, "gateway": "veth → TUN → выбранный выход", "tunnel": a.engine.Tunnel, "healthTarget": a.engine.healthURL, "healthSecondary": a.engine.healthFallback, "failureMode": failureMode(a.store.State.FailureMode), "channel": a.channel, "actualExit": a.actualExit(), "checking": a.checking, "lastError": a.lastError, "storageWarning": a.store.Warning, "revision": a.revision, "healthRevision": a.healthRevision, "operation": a.operation, "checks": a.checkSummary, "defaultPassword": a.defaultPassword, "version": appVersion, "sampleTime": time.Now().UTC().Format(time.RFC3339)}
	if a.startup != nil {
		v := *a.startup
		m["startup"] = v
	}
	m["activeMembers"] = activeMembers
	return m
}

func (a *App) statusAPI(w http.ResponseWriter, r *http.Request, session Session) {
	a.mu.Lock()
	m := a.statusLocked(session)
	known, err := strconv.ParseUint(r.URL.Query().Get("health"), 10, 64)
	if err != nil || known != a.healthRevision {
		health := map[string]Health{}
		for id, h := range a.health {
			health[id] = h
		}
		m["health"] = health
	}
	a.mu.Unlock()
	respond(w, 200, m)
}

func (a *App) diagnosticsAPI(w http.ResponseWriter) {
	a.mu.Lock()
	boot := StartupStatus{Ready: true}
	if a.startup != nil {
		boot = *a.startup
	}
	events := append([]Event{}, a.events...)
	operation := a.operation
	a.mu.Unlock()
	r, _ := a.engine.snapshot()
	m := M{"version": appVersion, "os": runtime.GOOS, "architecture": runtime.GOARCH, "startup": boot, "operation": operation, "processRunning": r != nil && r.alive.Load(), "guardReady": !a.engine.Tunnel || guardReady(), "tunRouteReady": !a.engine.Tunnel || tunnelReady(), "clientPath": "Не проверен: HTTPS панели не подтверждает маркировку и firewall RouterOS. Проверьте интернет с выбранного LAN-клиента", "events": events, "resources": systemResources(a.engine.DataDir), "secrets": "URL подписок, ключи и сырые журналы не включены"}
	if r != nil && r.cmd != nil && r.cmd.Process != nil {
		m["process"] = inspectProcess(r.cmd.Process.Pid)
		children := []M{}
		for _, child := range r.aux {
			if child.cmd != nil && child.cmd.Process != nil {
				children = append(children, inspectProcess(child.cmd.Process.Pid))
			}
		}
		m["children"] = children
	}
	respond(w, 200, m)
}
