package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Health struct {
	OK         bool   `json:"ok"`
	HTTPSms    int64  `json:"httpsMs,omitempty"`
	TCPms      int64  `json:"tcpMs,omitempty"`
	TCPok      bool   `json:"tcpOk"`
	TCPmeaning string `json:"tcpMeaning"`
	Code       string `json:"code,omitempty"`
	Error      string `json:"error,omitempty"`
	Checked    string `json:"checked"`
	Target     string `json:"target,omitempty"`
}
type safeBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (b *safeBuffer) Write(v []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.b) < 16384 {
		n := min(16384-len(b.b), len(v))
		b.b = append(b.b, v[:n]...)
	}
	return len(v), nil
}
func (b *safeBuffer) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.ToLower(string(b.b))
}

type Running struct {
	cmd       *exec.Cmd
	done      chan struct{}
	alive     atomic.Bool
	logs      safeBuffer
	aux       []*Running
	localPort int
}

func (r *Running) Stop() {
	if r == nil {
		return
	}
	defer func() {
		r.alive.Store(false)
		for _, child := range r.aux {
			child.Stop()
		}
	}()
	if r.alive.Load() && r.cmd != nil && r.cmd.Process != nil {
		if e := r.cmd.Process.Signal(syscall.SIGTERM); e != nil {
			_ = r.cmd.Process.Kill()
		}
	}
	select {
	case <-r.done:
		return
	case <-time.After(3 * time.Second):
		_ = r.cmd.Process.Kill()
		<-r.done
	}
}

type Engine struct {
	stateMu         sync.RWMutex
	generation      uint64
	probeGate       chan struct{}
	gateOnce        sync.Once
	checkHook       func(context.Context, int, string) error
	probeHook       func(context.Context, Profile) Health
	Binary, Runtime string
	XrayBinary      string
	current         *Running
	currentProfile  *Profile
	Tunnel          bool
	healthURL       string
	preflightHook   func(Profile) error
	launchHook      func(*Profile) (*Running, error)
	lastFailure     string
}

func compileConfig(p *Profile, httpPort int, tunnel bool) M {
	out := M{"type": "direct", "tag": "exit"}
	if p != nil {
		out = M{}
		for k, v := range p.Out {
			out[k] = v
		}
		// uTLS fingerprints describe TCP TLS ClientHello, not QUIC. Xray
		// subscriptions may carry the field even on Hysteria2. Also normalize
		// previously saved profiles without mutating their persistent identity.
		if p.Protocol == "hysteria2" || p.Protocol == "tuic" {
			tlsOptions := M{}
			for k, v := range obj(out, "tls") {
				if k != "utls" {
					tlsOptions[k] = v
				}
			}
			out["tls"] = tlsOptions
		}
		out["tag"] = "exit"
		if str(p.Out, "type") == "xray" {
			out = M{"type": "socks", "tag": "exit", "server": "127.0.0.1", "server_port": 2090, "version": "5"}
			// TUN's auto_detect_interface must not bind the local SOCKS hop to
			// veth: a loopback destination needs the loopback device on Linux.
			if tunnel {
				out["bind_interface"] = "lo"
			}
		}
	}
	c := M{"log": M{"level": "error", "timestamp": false}, "dns": M{"servers": []any{M{"type": "local", "tag": "bootstrap", "prefer_go": true}}}, "outbounds": []any{out}, "route": M{"final": "exit", "default_domain_resolver": "bootstrap"}, "inbounds": []any{M{"type": "http", "tag": "health", "listen": "127.0.0.1", "listen_port": httpPort}}}
	if tunnel {
		c["inbounds"] = append(c["inbounds"].([]any), M{"type": "tun", "tag": "gateway", "interface_name": "axvpn0", "address": []string{"172.30.255.1/30"}, "mtu": 1400, "auto_route": true, "iproute2_table_index": 2022, "iproute2_rule_index": 9000, "strict_route": true, "stack": "system"})
		obj(c, "route")["auto_detect_interface"] = true
	}
	return c
}
func (e *Engine) configFile(c M) (string, error) {
	if er := os.MkdirAll(e.Runtime, 0700); er != nil {
		return "", er
	}
	f, er := os.CreateTemp(e.Runtime, "core-*.json")
	if er != nil {
		return "", er
	}
	name := f.Name()
	_ = f.Chmod(0600)
	er = json.NewEncoder(f).Encode(c)
	ce := f.Close()
	if er == nil {
		er = ce
	}
	if er != nil {
		os.Remove(name)
	}
	return name, er
}
func (e *Engine) Validate(c M) error { return e.validateContext(context.Background(), c) }
func (e *Engine) validateContext(parent context.Context, c M) error {
	f, er := e.configFile(c)
	if er != nil {
		return er
	}
	defer os.Remove(f)
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Binary, "check", "-c", f)
	if cmd.Run() != nil {
		return errors.New("Ядро отклонило конфигурацию; профиль или параметры не поддерживаются")
	}
	return nil
}
func (e *Engine) Start(c M, port int) (*Running, error) {
	return e.startContext(context.Background(), c, port)
}
func (e *Engine) startContext(ctx context.Context, c M, port int) (*Running, error) {
	hasTun := false
	for _, v := range arr(c, "inbounds") {
		if m, ok := v.(M); ok && str(m, "type") == "tun" {
			hasTun = true
		}
	}
	if er := e.validateContext(ctx, c); er != nil {
		return nil, er
	}
	// Refuse an occupied health port instead of accepting another listener.
	reservation, er := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if er != nil {
		return nil, errors.New("Локальный порт проверки уже занят другим процессом")
	}
	reservation.Close()
	f, er := e.configFile(c)
	if er != nil {
		return nil, er
	}
	defer os.Remove(f)
	r := &Running{done: make(chan struct{})}
	r.cmd = exec.Command(e.Binary, "run", "-c", f)
	r.cmd.Stdout = &r.logs
	r.cmd.Stderr = &r.logs
	if er = r.cmd.Start(); er != nil {
		return nil, errors.New("Не удалось запустить ядро")
	}
	r.alive.Store(true)
	go func() { _ = r.cmd.Wait(); r.alive.Store(false); close(r.done) }()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			r.Stop()
			return nil, ctx.Err()
		}
		if !r.alive.Load() {
			// Logs remain bounded and local to this process.
			r.Stop()
			return nil, errors.New("Ядро завершилось при запуске")
		}
		c, er := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if er == nil {
			c.Close()
			time.Sleep(60 * time.Millisecond)
			if r.alive.Load() && (!hasTun || tunnelReady()) {
				return r, nil
			}
			if !r.alive.Load() {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	// Logs remain bounded and local to this process.
	r.Stop()
	return nil, errors.New("Ядро не открыло вход проверки")
}
func freePort() (int, error) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return 0, e
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p, nil
}
func diagnostic(logs, protocol string) string {
	logs = strings.ToLower(logs)
	switch {
	case strings.Contains(logs, "unsupported usage for utls"):
		return "Конфигурация QUIC: TCP fingerprint uTLS несовместим с Hysteria2/TUIC"
	case strings.Contains(logs, "certificate signed by unknown authority"):
		return "TLS: сертификат сервера выдан недоверенным центром"
	case strings.Contains(logs, "certificate is valid for") || strings.Contains(logs, "cannot validate certificate"):
		return "TLS: сертификат сервера не соответствует SNI"
	case strings.Contains(logs, "reality"):
		return "REALITY: проверьте SNI, публичный ключ и shortId"
	case strings.Contains(logs, "certificate") || strings.Contains(logs, "tls"):
		if protocol == "hysteria2" || protocol == "tuic" {
			return "TLS/QUIC: не удалось установить защищённое соединение с сервером"
		}
		return "TLS: проверьте SNI, время и сертификат сервера"
	case strings.Contains(logs, "auth") || strings.Contains(logs, "password") || strings.Contains(logs, "user"):
		return "Сервер отклонил авторизацию; проверьте UUID/пароль"
	case strings.Contains(logs, "dns") || strings.Contains(logs, "lookup"):
		return "DNS: не удалось разрешить адрес"
	case strings.Contains(logs, "timeout") || strings.Contains(logs, "deadline"):
		return "Тайм-аут канала; проверьте сеть и доступность UDP для Hysteria2"
	}
	return "HTTPS через канал не прошёл: сеть, авторизация или сервер; точная причина не определена"
}
func httpsVia(port int, target string) error {
	return httpsViaContext(context.Background(), port, target)
}
func httpsViaContext(parent context.Context, port int, target string) error {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", target, nil)
	if e != nil || req.URL.Scheme != "https" {
		return errors.New("Некорректная HTTPS цель")
	}
	host := req.URL.Hostname()
	targetPort := req.URL.Port()
	if targetPort == "" {
		targetPort = "443"
	}
	authority := net.JoinHostPort(host, targetPort)
	c, e := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if e != nil {
		return e
	}
	defer c.Close()
	stopClose := context.AfterFunc(ctx, func() { c.Close() })
	defer stopClose()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(c)
	resp, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if e != nil {
		return e
	}
	if resp.StatusCode != 200 {
		return errors.New("Канал отклонил CONNECT")
	}
	tc := tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	defer tc.Close()
	if e = tc.HandshakeContext(ctx); e != nil {
		return e
	}
	req.Header.Set("User-Agent", "AxVPN-Health/0.1")
	req.Close = true
	if e = req.Write(tc); e != nil {
		return e
	}
	res, e := http.ReadResponse(bufio.NewReader(tc), req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(b) > 65536 || res.StatusCode != 200 && res.StatusCode != 204 {
		return errors.New("Неожиданный HTTPS ответ")
	}
	return nil
}
func (e *Engine) Probe(p Profile) Health { return e.ProbeContext(context.Background(), p) }
func (e *Engine) ProbeContext(parent context.Context, p Profile) Health {
	h := Health{Checked: time.Now().UTC().Format(time.RFC3339), TCPmeaning: "Доступность TCP-порта сервера, не VPN"}
	usesQUIC := p.Protocol == "hysteria2" || p.Protocol == "tuic"
	if usesQUIC {
		h.TCPmeaning = "TCP не проверяется: транспорт UDP/QUIC; работоспособность проверяется HTTPS через канал"
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	e.gateOnce.Do(func() { e.probeGate = make(chan struct{}, 1) })
	select {
	case e.probeGate <- struct{}{}:
		defer func() { <-e.probeGate }()
	case <-ctx.Done():
		h.Error = "Проверка отменена или истёк тайм-аут"
		return h
	}
	if e.probeHook != nil {
		return e.probeHook(ctx, p)
	}
	// Composite exits can still use another member; do not classify the whole
	// group from the first server's display address.
	if len(p.Members) == 0 && len(obj(obj(p.Out, "config"), "balance")) == 0 && missingIPv6Route(ctx, p.Host) {
		h.Code = "ipv6_unavailable"
		h.Error = "Нет IPv6: у сервера только IPv6-адреса, а у контейнера нет доступного IPv6-маршрута"
		h.TCPmeaning = "Соединение не проверялось: сначала нужен IPv6-доступ контейнера"
		return h
	}
	if !usesQUIC {
		t := time.Now()
		c, er := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(p.Host, fmt.Sprint(p.Port)))
		if er == nil {
			h.TCPok = true
			h.TCPms = time.Since(t).Milliseconds()
			c.Close()
		}
	}
	port, er := freePort()
	if er != nil {
		h.Error = "Нет локального порта"
		return h
	}
	r, er := e.startProfileContext(ctx, &p, port, false)
	if er != nil {
		h.Error = er.Error()
		return h
	}
	defer r.Stop()
	var ms int64
	h.Target, ms, er = e.checkTargets(ctx, port)
	if er == nil {
		h.OK = true
		h.HTTPSms = ms
	} else {
		h.Error = diagnostic(r.logs.text(), p.Protocol)
		if strings.Contains(strings.ToLower(er.Error()), "certificate") {
			h.Error = "TLS HTTPS-цели: сертификат не прошёл проверку"
		}
	}
	return h
}
func (e *Engine) launch(p *Profile) (*Running, error) {
	return e.launchContext(context.Background(), p)
}
func (e *Engine) launchContext(ctx context.Context, p *Profile) (*Running, error) {
	if e.launchHook != nil {
		return e.launchHook(p)
	}
	return e.startProfileContext(ctx, p, 2080, e.Tunnel)
}

// Check first. Stop/start is necessarily disruptive for existing sessions. Persist
// only after successful launch; restore old process on launch or disk-write failure.
func (e *Engine) Switch(p Profile, persist func() error) error {
	return e.switchContext(context.Background(), p, persist)
}
func (e *Engine) switchContext(ctx context.Context, p Profile, persist func() error) error {
	if !p.Supported {
		return errors.New("Профиль недоступен")
	}
	if e.preflightHook != nil {
		if er := e.preflightHook(p); er != nil {
			return er
		}
	} else {
		if er := e.validateProfileContext(ctx, &p, 2080, e.Tunnel); er != nil {
			return er
		}
		h := e.ProbeContext(ctx, p)
		if !h.OK {
			return errors.New(h.Error)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	previous, old := e.snapshot()
	previous.Stop()
	e.setCurrent(nil, old)
	r, er := e.launchContext(ctx, &p)
	if er == nil && (e.launchHook == nil || e.checkHook != nil) {
		_, _, er = e.checkTargets(ctx, 2080)
	}
	if er == nil {
		er = persist()
	}
	if er != nil {
		r.Stop()
		if previous == nil {
			e.setCurrent(nil, old)
			return errors.New("Переключение не удалось; выход остаётся закрыт")
		}
		back, re := e.launch(old)
		if re == nil && (e.launchHook == nil || e.checkHook != nil) {
			_, _, re = e.checkTargets(context.Background(), 2080)
		}
		if re != nil {
			back.Stop()
			back = nil
		}
		e.setCurrent(back, old)
		if re != nil {
			return errors.New("Переключение и откат не удались; выход закрыт, требуется проверка ядра")
		}
		return errors.New("Переключение отменено, восстановлен предыдущий выход")
	}
	e.setCurrent(r, &p)
	return nil
}
func (e *Engine) Cleanup() {
	r, _ := e.snapshot()
	r.Stop()
	e.setCurrent(nil, nil)
	files, _ := filepath.Glob(filepath.Join(e.Runtime, "core-*.json"))
	for _, f := range files {
		os.Remove(f)
	}
}

func (e *Engine) snapshot() (*Running, *Profile) {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	return e.current, e.currentProfile
}
func (e *Engine) setCurrent(r *Running, p *Profile) {
	e.stateMu.Lock()
	e.generation++
	e.current = r
	e.currentProfile = p
	e.stateMu.Unlock()
}
func (e *Engine) running() bool { v, _ := e.status(); return v }
func (e *Engine) status() (bool, uint64) {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	return e.current != nil && e.current.alive.Load(), e.generation
}
func (e *Engine) checkHTTPS(ctx context.Context, port int, target string) error {
	if e.checkHook != nil {
		return e.checkHook(ctx, port, target)
	}
	return httpsViaContext(ctx, port, target)
}

func (e *Engine) checkTargets(ctx context.Context, port int) (string, int64, error) {
	var err error
	for _, target := range []string{e.healthURL, "https://cp.cloudflare.com/generate_204"} {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		start := time.Now()
		err = e.checkHTTPS(ctx, port, target)
		if err == nil {
			return target, time.Since(start).Milliseconds(), nil
		}
	}
	return "", 0, err
}
