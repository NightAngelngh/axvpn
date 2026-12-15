package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/* web/assets/*
var webFS embed.FS

type Session struct {
	CSRF    string
	Expires time.Time
}
type App struct {
	persistMu       sync.Mutex
	startup         *StartupStatus
	operation       OperationStatus
	checkSummary    CheckSummary
	healthRevision  uint64
	defaultPassword bool
	events          []Event
	loginAttempts   map[string]loginWindow
	loginGate       chan struct{}
	loginOnce       sync.Once
	backupGate      chan struct{}
	backupOnce      sync.Once
	ctx             context.Context
	controlMu       sync.Mutex
	checkCancel     context.CancelFunc
	checkDone       chan struct{}
	checking        bool
	monitorCancel   context.CancelFunc
	lastError       string
	operationDone   chan struct{}
	channel         ChannelStatus
	cache           map[string]cachedInventory
	revision        uint64
	mu              sync.Mutex
	authMu          sync.Mutex
	sessions        map[string]Session
	attempts        int
	attemptWindow   time.Time
	store           *Store
	engine          *Engine
	health          map[string]Health
	busy            bool
	job             string
	secure          bool
	fetch           func(context.Context, string) ([]byte, error)
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, e error) { respond(w, 400, M{"error": e.Error()}) }
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Header.Get("Content-Type") != "application/json" {
		return errors.New("Нужен application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxImport+32768)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return errors.New("Некорректный JSON или превышен размер")
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("Лишние данные JSON")
	}
	return nil
}
func (a *App) auth(r *http.Request) (Session, bool) {
	c, e := r.Cookie("axvpn")
	if e != nil {
		return Session{}, false
	}
	a.authMu.Lock()
	defer a.authMu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || time.Now().After(s.Expires) {
		delete(a.sessions, c.Value)
		return Session{}, false
	}
	return s, true
}
func (a *App) login(w http.ResponseWriter, r *http.Request) { a.loginImpl(w, r) }
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if r.Method == "POST" {
		origin := r.Header.Get("Origin")
		scheme := "https"
		if !a.secure {
			scheme = "http"
		}
		if origin != "" && origin != scheme+"://"+r.Host {
			respond(w, 403, M{"error": "Недопустимый Origin"})
			return
		}
	}

	if r.URL.Path == "/api/healthz" {
		a.mu.Lock()
		boot := StartupStatus{Phase: "ready", Ready: a.store != nil}
		if a.startup != nil {
			boot = *a.startup
		}
		a.mu.Unlock()
		respond(w, 200, M{"alive": true, "startup": boot, "version": appVersion})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		a.mu.Lock()
		missing := a.store == nil
		a.mu.Unlock()
		if missing {
			respond(w, 503, M{"error": "Постоянное хранилище недоступно. Проверьте /data и перезапустите контейнер; настройки не сбрасывались"})
			return
		}
	}
	if r.URL.Path == "/api/login" {
		a.login(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		sub, _ := fs.Sub(webFS, "web")
		http.FileServer(http.FS(sub)).ServeHTTP(w, r)
		return
	}
	session, ok := a.auth(r)
	if !ok {
		respond(w, 401, M{"error": "Войдите в панель"})
		return
	}

	if r.Method == "GET" && r.URL.Path == "/api/status" {
		a.statusAPI(w, r, session)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/diagnostics" {
		a.diagnosticsAPI(w)
		return
	}
	if r.URL.Path == "/api/backup/export" || r.URL.Path == "/api/backup/restore" {
		if r.Method != "POST" || r.Header.Get("X-CSRF-Token") != session.CSRF {
			respond(w, 403, M{"error": "Нужен авторизованный POST"})
			return
		}
		a.backupAPI(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/traffic" {
		running, generation := a.engine.status()
		down, up, ok := trafficCounters()
		respond(w, 200, M{"download": down, "upload": up, "available": ok && running, "sampleMs": time.Now().UnixMilli(), "generation": generation})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/state" {
		a.mu.Lock()
		sources := []Source{}
		for _, s := range a.store.State.Sources {
			v := s
			v.Remote = s.URL != ""
			v.URL = ""
			v.Profiles = a.publicProfiles(s)

			sources = append(sources, v)
		}
		payload := a.statusLocked(session)
		payload["sources"] = sources
		a.mu.Unlock()
		respond(w, 200, payload)
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	if r.Header.Get("X-CSRF-Token") != session.CSRF {
		respond(w, 403, M{"error": "Недопустимый CSRF token"})
		return
	}
	if r.URL.Path == "/api/logout" {
		c, _ := r.Cookie("axvpn")
		a.authMu.Lock()
		delete(a.sessions, c.Value)
		a.authMu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "axvpn", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode})
		respond(w, 200, M{"ok": true})
		return
	}

	if r.URL.Path == "/api/password" {
		var in struct {
			Current  string `json:"current"`
			Password string `json:"password"`
		}
		if err := decode(w, r, &in); err != nil {
			fail(w, err)
			return
		}
		err := a.commitState(func(s *State) error {
			if !(&Store{State: *s}).Password(in.Current) {
				return errors.New("Текущий пароль неверен")
			}
			return setStatePassword(s, in.Password)
		})
		if err != nil {
			fail(w, err)
			return
		}
		cookie, _ := r.Cookie("axvpn")
		a.authMu.Lock()
		a.sessions = map[string]Session{cookie.Value: session}
		a.authMu.Unlock()
		a.mu.Lock()
		a.defaultPassword = in.Password == "admin"
		a.mu.Unlock()
		respond(w, 200, M{"ok": true})
		return
	}
	if r.URL.Path == "/api/cancel-check" {
		var in struct{}
		if err := decode(w, r, &in); err != nil {
			fail(w, err)
			return
		}
		a.cancelChecks()
		respond(w, 200, M{"ok": true})
		return
	}
	if r.URL.Path == "/api/failure-mode" {
		var in struct {
			Mode string `json:"mode"`
		}
		if err := decode(w, r, &in); err != nil {
			fail(w, err)
			return
		}
		if in.Mode != "block" && in.Mode != "direct" && in.Mode != "reconnect" {
			fail(w, errors.New("Неизвестный режим отказа"))
			return
		}
		if err := a.setFailureMode(in.Mode); err != nil {
			if errors.Is(err, errBusy) {
				respond(w, 409, M{"error": err.Error()})
				return
			}
			fail(w, err)
			return
		}
		respond(w, 200, M{"ok": true})
		return
	}
	var in MutationInput
	if e := decode(w, r, &in); e != nil {
		fail(w, e)
		return
	}
	if r.URL.Path == "/api/check" {
		a.startChecks(w, in.ID)
		return
	}
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		respond(w, 409, M{"error": "Дождитесь завершения текущей операции"})
		return
	}
	a.busy = true
	a.mu.Unlock()
	queued := false
	fw := &finishWriter{ResponseWriter: w, finish: func() {
		if !queued {
			a.mu.Lock()
			a.busy = false
			a.operation = OperationStatus{}
			a.mu.Unlock()
		}
	}}
	w = fw
	defer fw.once.Do(fw.finish)

	switch r.URL.Path {

	case "/api/import", "/api/refresh":
		if strings.Contains(r.Header.Get("Prefer"), "respond-async") {
			queued = true
		}
		a.importRequest(w, r, in)
	case "/api/select":
		a.mu.Lock()
		ready := a.controlReady()
		a.mu.Unlock()
		if !ready {
			respond(w, 503, M{"error": "VPN не готов: проверьте сообщение запуска в панели"})
			return
		}
		a.mu.Lock()
		var p *Profile
		if in.ID == "direct" {
			p = &Profile{ID: "direct", Name: "Напрямую", Protocol: "direct", Supported: true, Out: M{"type": "direct"}}
		}
		for _, src := range a.store.State.Sources {
			for _, v := range a.inventory(src) {
				if v.ID == in.ID {
					x := v
					p = &x
				}
			}
		}
		if p == nil || !p.Supported {
			a.mu.Unlock()
			fail(w, errors.New("Профиль не найден или недоступен"))
			return
		}
		if a.checkCancel != nil {
			a.checkCancel()
		}
		if a.monitorCancel != nil {
			a.monitorCancel()
		}
		done := make(chan struct{})
		a.operationDone = done
		a.operation = OperationStatus{Phase: "queued", Started: time.Now().UTC().Format(time.RFC3339)}
		a.lastError = ""
		a.mu.Unlock()
		// This handler's deferred busy reset is skipped for a queued switch.
		queued = true
		go a.selectProfile(*p, done)
		respond(w, 202, M{"ok": true})

	case "/api/delete":
		err := a.commitState(func(s *State) error {
			next := []Source{}
			for _, src := range s.Sources {
				if src.ID != in.ID {
					next = append(next, src)
				}
			}
			s.Sources = next
			return nil
		})
		if err != nil {
			fail(w, err)
			return
		}
		respond(w, 200, M{"ok": true})
	default:
		w.WriteHeader(404)
	}
}
func ensureTLS(dir string) error {
	cert := filepath.Join(dir, "panel.crt")
	key := filepath.Join(dir, "panel.key")
	if _, e := os.Stat(cert); e == nil {
		_, e = os.Stat(key)
		return e
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "AxVPN local panel"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost", "axvpn.local"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("172.31.255.2")}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if e != nil {
		return e
	}
	kb, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return e
	}
	if e = atomicFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})); e != nil {
		return e
	}
	return atomicFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "platform" {
		json.NewEncoder(os.Stdout).Encode(platformProbe())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "stop-core" {
		json.NewEncoder(os.Stdout).Encode(stopCoreProbe())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("AxVPN " + appVersion + " / sing-box 1.14.8 / Xray 26.11.9")
		return
	}
	dir := env("AXVPN_DATA", "/data")
	engine := &Engine{Binary: env("AXVPN_CORE", "/bin/sing-box"), XrayBinary: env("AXVPN_XRAY", "/bin/xray"), Runtime: env("AXVPN_RUNTIME", "/run/axvpn"), DataDir: dir, Tunnel: platformTunnel(), healthURL: env("AXVPN_HEALTH_PRIMARY", "https://www.gstatic.com/generate_204"), healthFallback: env("AXVPN_HEALTH_SECONDARY", "https://cp.cloudflare.com/generate_204")}
	a := &App{engine: engine, sessions: map[string]Session{}, startup: &StartupStatus{Phase: "starting"}, secure: os.Getenv("AXVPN_TLS") == "1" && os.Getenv("AXVPN_DEV_HTTP") != "1"}
	engine.phaseHook = a.phase
	// Never leave an unguarded forwarding namespace alive while serving recovery UI.
	if engine.Tunnel {
		if err := quarantineForwarding(); err != nil {
			log.Print("Не удалось закрыть forwarding; запуск остановлен для защиты выхода")
			return
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	a.ctx = ctx
	addr := env("AXVPN_LISTEN", ":7070")
	if os.Getenv("AXVPN_DEV_HTTP") == "1" {
		addr = "127.0.0.1:8080"
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Print("Не удалось открыть порт панели; проверьте конфликт порта и интерфейс")
		return
	}
	server := &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	if a.secure {
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		cert, err := panelCertificate(dir)
		if err != nil {
			listener.Close()
			log.Print("Не удалось подготовить TLS панели")
			return
		}
		server.TLSConfig.Certificates = []tls.Certificate{cert}
	}
	workers := make(chan struct{})
	go func() {
		defer close(workers)
		a.initialize(ctx)
		if ctx.Err() == nil {
			a.monitor(ctx)
		}
	}()
	go func() {
		<-ctx.Done()
		stop, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		server.Shutdown(stop)
	}()
	log.Print("AxVPN: панель запущена; подготовка VPN выполняется отдельно")
	if a.secure {
		err = server.ServeTLS(listener, "", "")
	} else {
		err = server.Serve(listener)
	}
	cancel()
	a.cancelChecks()
	a.mu.Lock()
	if a.monitorCancel != nil {
		a.monitorCancel()
	}
	a.mu.Unlock()
	select {
	case <-workers:
	case <-time.After(5 * time.Second):
	}
	engine.Cleanup()
	if err != nil && err != http.ErrServerClosed {
		log.Print("Ошибка HTTP панели")
	}
}

func readBootstrapPassword() (string, error) {
	f := os.Getenv("AXVPN_PASSWORD_FILE")
	if f == "" {
		return "", nil
	}
	b, err := readLimitedFile(f, 4096)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
