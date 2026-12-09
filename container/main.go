package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	ctx           context.Context
	controlMu     sync.Mutex
	checkCancel   context.CancelFunc
	checkDone     chan struct{}
	checking      bool
	monitorCancel context.CancelFunc
	lastError     string
	operationDone chan struct{}
	channel       ChannelStatus
	cache         map[string]cachedInventory
	revision      uint64
	mu            sync.Mutex
	authMu        sync.Mutex
	sessions      map[string]Session
	attempts      int
	attemptWindow time.Time
	store         *Store
	engine        *Engine
	health        map[string]Health
	busy          bool
	job           string
	secure        bool
	fetch         func(context.Context, string) ([]byte, error)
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
func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, e)
		return
	}
	a.authMu.Lock()
	if time.Since(a.attemptWindow) > time.Minute {
		a.attemptWindow = time.Now()
		a.attempts = 0
	}
	a.attempts++
	n := a.attempts
	a.authMu.Unlock()
	if n > 8 {
		respond(w, 429, M{"error": "Слишком много попыток. Подождите минуту"})
		return
	}
	a.mu.Lock()
	valid := a.store.Password(in.Password)
	a.mu.Unlock()
	if !valid {
		respond(w, 401, M{"error": "Неверный пароль"})
		return
	}
	t := token()
	s := Session{CSRF: token(), Expires: time.Now().Add(8 * time.Hour)}
	a.authMu.Lock()
	for k, v := range a.sessions {
		if time.Now().After(v.Expires) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) > 64 {
		a.sessions = map[string]Session{}
	}
	a.sessions[t] = s
	a.authMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "axvpn", Value: t, Path: "/", HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	respond(w, 200, M{"csrf": s.CSRF})
}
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
	if r.Method == "GET" && r.URL.Path == "/api/traffic" {
		running, generation := a.engine.status()
		down, up, ok := trafficCounters()
		respond(w, 200, M{"download": down, "upload": up, "available": ok && running, "sampleMs": time.Now().UnixMilli(), "generation": generation})
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/state" {
		a.mu.Lock()
		sources := []Source{}
		found := false
		for _, s := range a.store.State.Sources {
			v := s
			v.Remote = s.URL != ""
			v.URL = ""
			v.Profiles = a.publicProfiles(s)
			if a.store.State.Active != nil && findPublicProfile(v.Profiles, a.store.State.Active.ID) != nil {
				found = true
			}

			sources = append(sources, v)
		}
		var active *Profile
		if a.store.State.Active != nil {
			v := *a.store.State.Active
			v.Out = nil
			v.Members = nil
			for _, src := range sources {
				if shown := findPublicProfile(src.Profiles, v.ID); shown != nil {
					v.Name = shown.Name
					v.Members = shown.Members
				}
			}
			active = &v
		}
		alive := a.engine.running()
		payload := M{"sources": sources, "active": active, "orphan": active != nil && !found, "running": alive, "busy": a.busy, "job": a.job, "csrf": session.CSRF, "gateway": "veth → TUN → выбранный выход", "tunnel": a.engine.Tunnel, "healthTarget": a.engine.healthURL, "failureMode": failureMode(a.store.State.FailureMode), "channel": a.channel, "actualExit": a.actualExit(), "checking": a.checking, "lastError": a.lastError, "storageWarning": a.store.Warning, "revision": a.revision}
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
		if e := decode(w, r, &in); e != nil {
			fail(w, e)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.store.Password(in.Current) {
			fail(w, errors.New("Текущий пароль неверен"))
			return
		}
		if e := a.store.ChangePassword(in.Password); e != nil {
			fail(w, e)
			return
		}
		c, _ := r.Cookie("axvpn")
		a.authMu.Lock()
		a.sessions = map[string]Session{c.Value: session}
		a.authMu.Unlock()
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
	var in struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
		Text string `json:"text"`
	}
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
	defer func() {
		if !queued {
			a.mu.Lock()
			a.busy = false
			a.mu.Unlock()
		}
	}()
	switch r.URL.Path {
	case "/api/import", "/api/refresh":
		id := token()[:16]
		name := safeName(in.Name)
		rawURL := in.URL
		text := []byte(in.Text)
		index := -1
		if r.URL.Path == "/api/refresh" {
			a.mu.Lock()
			for i, s := range a.store.State.Sources {
				if s.ID == in.ID {
					index = i
					id = s.ID
					name = s.Name
					rawURL = s.URL
				}
			}
			a.mu.Unlock()
			if index < 0 || rawURL == "" {
				fail(w, errors.New("У этой группы нет URL подписки"))
				return
			}
		}
		if rawURL != "" {
			fetch := a.fetch
			if fetch == nil {
				fetch = fetchSubscription
			}
			b, e := fetch(r.Context(), rawURL)
			if e != nil {
				fail(w, e)
				return
			}
			text = b
		}
		ps, dups, e := parseProfiles(text, id)
		if e != nil {
			fail(w, e)
			return
		}
		src := Source{ID: id, Name: name, URL: rawURL, Updated: time.Now().UTC().Format(time.RFC3339), Profiles: ps, Duplicates: dups}
		a.mu.Lock()
		defer a.mu.Unlock()
		old := append([]Source{}, a.store.State.Sources...)
		if index >= 0 {
			a.store.State.Sources[index] = src
		} else {
			if len(old) >= 32 {
				fail(w, errors.New("Лимит 32 подписки/группы"))
				return
			}
			a.store.State.Sources = append(a.store.State.Sources, src)
		}
		if e = a.store.Save(); e != nil {
			a.store.State.Sources = old
			fail(w, errors.New("Не удалось сохранить подписку"))
			return
		}
		delete(a.cache, id)
		a.revision++
		respond(w, 200, M{"ok": true, "count": len(ps), "duplicates": dups})
	case "/api/select":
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
		a.lastError = ""
		a.mu.Unlock()
		// This handler's deferred busy reset is skipped for a queued switch.
		queued = true
		go a.selectProfile(*p, done)
		respond(w, 202, M{"ok": true})
	case "/api/delete":
		a.mu.Lock()
		defer a.mu.Unlock()
		old := a.store.State.Sources
		next := []Source{}
		for _, s := range old {
			if s.ID != in.ID {
				next = append(next, s)
			}
		}
		a.store.State.Sources = next
		if e := a.store.Save(); e != nil {
			a.store.State.Sources = old
			fail(w, errors.New("Не удалось сохранить"))
			return
		}
		respond(w, 200, M{"ok": true})
		a.cache = nil
		a.revision++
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
		fmt.Println("AxVPN 0.3.2 / sing-box 1.14.8 / Xray 26.11.9")
		return
	}
	dir := env("AXVPN_DATA", "/data")
	var password string
	if f := os.Getenv("AXVPN_PASSWORD_FILE"); f != "" {
		b, e := os.ReadFile(f)
		if e != nil {
			log.Fatal("Не прочитан файл пароля")
		}
		password = strings.TrimSpace(string(b))
	}
	s, e := openStore(dir, os.Getenv("AXVPN_KEY_FILE"), password)
	if e != nil {
		log.Fatal(e)
	}
	engine := &Engine{Binary: env("AXVPN_CORE", "/bin/sing-box"), XrayBinary: env("AXVPN_XRAY", "/bin/xray"), Runtime: env("AXVPN_RUNTIME", "/run/axvpn"), Tunnel: platformTunnel(), healthURL: "https://www.gstatic.com/generate_204"}
	if e = verifyRuntime(engine.Runtime); e != nil {
		log.Fatal(e)
	}
	if engine.Tunnel {
		if e = prepareForwarding(); e != nil {
			log.Fatal("TUN: не удалось установить защиту forwarding; контейнер остановлен без прямого выхода")
		}
	}
	var initial *Running
	var startErr error
	if !s.RecoveryRequired {
		initial, startErr = engine.launch(s.State.Active)
	}
	engine.setCurrent(initial, s.State.Active)
	e = startErr
	if e != nil {
		log.Print("Ядро не запущено; данные сохранены, выход закрыт. Панель доступна для восстановления")
	}
	defer engine.Cleanup()
	a := &App{store: s, engine: engine, sessions: map[string]Session{}, secure: os.Getenv("AXVPN_TLS") == "1" && os.Getenv("AXVPN_DEV_HTTP") != "1"}
	if s.RecoveryRequired {
		a.channel = ChannelStatus{State: "blocked", Error: "Восстановлена резервная версия настроек. Выберите выход вручную"}
	}
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	a.ctx = monitorCtx
	defer stopMonitor()
	monitorDone := make(chan struct{})
	go func() { defer close(monitorDone); a.monitor(monitorCtx) }()
	defer func() {
		stopMonitor()
		a.cancelChecks()
		a.mu.Lock()
		done := a.operationDone
		checks := a.checkDone
		a.mu.Unlock()
		if done != nil {
			<-done
		}
		if checks != nil {
			<-checks
		}
		<-monitorDone
	}()
	addr := env("AXVPN_LISTEN", ":7070")
	if os.Getenv("AXVPN_DEV_HTTP") == "1" {
		addr = "127.0.0.1:8080"
	}
	server := &http.Server{Addr: addr, Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		server.Shutdown(ctx)
	}()
	log.Print("AxVPN: панель запущена; секреты и адреса подписок не журналируются")
	if a.secure {
		if e = ensureTLS(dir); e == nil {
			e = server.ListenAndServeTLS(filepath.Join(dir, "panel.crt"), filepath.Join(dir, "panel.key"))
		}
	} else {
		e = server.ListenAndServe()
	}
	if e != nil && e != http.ErrServerClosed {
		log.Print("Панель остановлена из-за ошибки запуска")
	}
}
