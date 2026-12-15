package main

import (
	"context"
	"os"
	"time"
)

const appVersion = "0.4.0"

type StartupStatus struct {
	Phase        string `json:"phase"`
	Code         string `json:"code,omitempty"`
	Message      string `json:"message,omitempty"`
	DataReady    bool   `json:"dataReady"`
	RuntimeReady bool   `json:"runtimeReady"`
	NetworkReady bool   `json:"networkReady"`
	Ready        bool   `json:"ready"`
}
type OperationStatus struct {
	Phase   string `json:"phase,omitempty"`
	Started string `json:"started,omitempty"`
}
type Event struct {
	Time    string `json:"time"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (a *App) event(code, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, Event{time.Now().UTC().Format(time.RFC3339), code, message})
	if len(a.events) > 50 {
		a.events = append([]Event{}, a.events[len(a.events)-50:]...)
	}
}
func (a *App) phase(phase string) {
	a.mu.Lock()
	a.operation.Phase = phase
	a.mu.Unlock()
}
func (a *App) controlReady() bool { return a.startup == nil || a.startup.Ready }

// The HTTP listener is started before this work. Only authenticated state is
// exposed, and forwarding stays off until the permanent guard is installed.
func (a *App) initialize(ctx context.Context) {
	a.controlMu.Lock()
	defer a.controlMu.Unlock()
	a.mu.Lock()
	a.busy = true
	a.startup = &StartupStatus{Phase: "storage"}
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.busy = false; a.operation = OperationStatus{}; a.mu.Unlock() }()
	failed := func(code, message string) {
		a.mu.Lock()
		a.startup.Code = code
		a.startup.Message = message
		a.startup.Phase = "blocked"
		a.startup.Ready = false
		a.channel = ChannelStatus{State: "blocked", Error: message}
		a.mu.Unlock()
		a.event(code, message)
	}
	if err := verifyDataMount(a.engine.DataDir); err != nil {
		failed("data_mount", err.Error())
		return
	}
	password, err := readBootstrapPassword()
	if err != nil {
		failed("bootstrap_password", "Не прочитан начальный пароль; проверьте файл в RouterOS")
		return
	}
	s, err := openStore(a.engine.DataDir, os.Getenv("AXVPN_KEY_FILE"), password)
	if err != nil {
		failed("storage_open", "Не удалось открыть постоянное хранилище. Проверьте mount, master.key и резервную копию; данные не сбрасывались")
		return
	}
	isDefault := s.Password("admin")
	a.mu.Lock()
	a.store = s
	a.defaultPassword = isDefault
	a.startup.DataReady = true
	a.startup.Phase = "runtime"
	a.revision++
	a.mu.Unlock()
	if err = verifyRuntime(a.engine.Runtime); err != nil {
		failed("runtime_mount", "Для /run нужен RAM-диск tmpfs; VPN не запущен, панель доступна")
		return
	}
	a.mu.Lock()
	a.startup.RuntimeReady = true
	a.startup.Phase = "network"
	a.mu.Unlock()
	if a.engine.Tunnel {
		if err = prepareForwarding(); err != nil {
			_ = quarantineForwarding()
			failed("network_guard", "Не удалось подготовить TUN/маршруты и защиту выхода. Исправьте сеть контейнера в RouterOS")
			return
		}
	}
	a.mu.Lock()
	a.startup.NetworkReady = true
	a.startup.Ready = true
	a.startup.Phase = "core"
	a.mu.Unlock()
	if !s.RecoveryRequired {
		launchCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		r, err := a.engine.launchContext(launchCtx, s.State.Active)
		cancel()
		a.engine.setCurrent(r, s.State.Active)
		if err != nil {
			a.setChannel(ChannelStatus{State: "blocked", Error: "Ядро не запущено. Выберите другой профиль или повторите запуск"})
			a.event("core_start", "Ядро не запущено; панель доступна, выход закрыт")
		}
	} else {
		a.setChannel(ChannelStatus{State: "blocked", Error: "Восстановлена резервная версия. Выберите выход вручную"})
	}
	a.mu.Lock()
	a.startup.Phase = "ready"
	a.mu.Unlock()
}
