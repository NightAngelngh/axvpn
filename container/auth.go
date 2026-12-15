package main

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"time"
)

type loginWindow struct {
	Count int
	Since time.Time
}

func (a *App) loginImpl(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &in); err != nil {
		fail(w, err)
		return
	}
	if len(in.Password) > 256 {
		respond(w, 401, M{"error": "Неверный пароль"})
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a.authMu.Lock()
	if a.loginAttempts == nil {
		a.loginAttempts = map[string]loginWindow{}
	}
	now := time.Now()
	for ip, v := range a.loginAttempts {
		if now.Sub(v.Since) > time.Minute {
			delete(a.loginAttempts, ip)
		}
	}
	v, knownHost := a.loginAttempts[host]
	if v.Since.IsZero() {
		v.Since = now
	}
	if v.Count >= 8 || (!knownHost && len(a.loginAttempts) >= 256) {
		a.authMu.Unlock()
		respond(w, 429, M{"error": "Слишком много попыток. Подождите минуту"})
		return
	}
	v.Count++
	a.loginAttempts[host] = v
	a.authMu.Unlock()
	a.loginOnce.Do(func() { a.loginGate = make(chan struct{}, 2) })
	select {
	case a.loginGate <- struct{}{}:
		defer func() { <-a.loginGate }()
	default:
		respond(w, 429, M{"error": "Проверка пароля занята; повторите через несколько секунд"})
		return
	}
	a.mu.Lock()
	snapshot := copyState(a.store.State)
	a.mu.Unlock()
	if !(&Store{State: snapshot}).Password(in.Password) {
		respond(w, 401, M{"error": "Неверный пароль"})
		return
	}
	t := token()
	session := Session{CSRF: token(), Expires: time.Now().Add(8 * time.Hour)}
	// A password may have changed while the KDF ran outside the state lock.
	// Publish the session before allowing another password commit to proceed.
	a.mu.Lock()
	if a.store.State.PasswordHash != snapshot.PasswordHash || a.store.State.PasswordSalt != snapshot.PasswordSalt {
		a.mu.Unlock()
		respond(w, 401, M{"error": "Пароль изменился. Повторите вход"})
		return
	}
	a.authMu.Lock()
	delete(a.loginAttempts, host)
	for k, v := range a.sessions {
		if time.Now().After(v.Expires) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 64 {
		a.authMu.Unlock()
		a.mu.Unlock()
		respond(w, 429, M{"error": "Лимит сеансов панели; завершите неиспользуемые сеансы"})
		return
	}
	if a.sessions == nil {
		a.sessions = map[string]Session{}
	}
	a.sessions[t] = session
	a.authMu.Unlock()
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "axvpn", Value: t, Path: "/", HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode, MaxAge: 28800})
	respond(w, 200, M{"csrf": session.CSRF})
}

func setStatePassword(s *State, password string) error {
	if len(password) < 4 || len(password) > 256 {
		return errors.New("Пароль должен содержать от 4 до 256 байт")
	}
	salt := random(16)
	key, err := pbkdf2.Key(sha256.New, password, salt, 210000, 32)
	if err != nil {
		return err
	}
	s.PasswordSalt = base64.StdEncoding.EncodeToString(salt)
	s.PasswordHash = base64.StdEncoding.EncodeToString(key)
	return nil
}
