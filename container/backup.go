package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

var backupMagic = []byte("AXVPNB1\n")

func backupKey(password string, salt []byte) ([]byte, error) {
	if len(password) < 8 || len(password) > 256 {
		return nil, errors.New("Пароль резервной копии: от 8 до 256 байт")
	}
	return pbkdf2.Key(sha256.New, password, salt, 210000, 32)
}
func encryptBackup(s State, password string) ([]byte, error) {
	plain, err := json.Marshal(s)
	if err != nil || len(plain) > maxImport {
		return nil, errors.New("Резервная копия превышает лимит")
	}
	salt := random(16)
	key, err := backupKey(password, salt)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := random(gcm.NonceSize())
	header := append(append(append([]byte{}, backupMagic...), salt...), nonce...)
	return gcm.Seal(header, nonce, plain, header), nil
}
func decryptBackup(data []byte, password string) (State, error) {
	var state State
	headerLen := len(backupMagic) + 16 + 12
	if len(data) < headerLen+16 || len(data) > maxImport+128 || !bytes.HasPrefix(data, backupMagic) {
		return state, errors.New("Неверный формат или размер резервной копии")
	}
	key, err := backupKey(password, data[len(backupMagic):len(backupMagic)+16])
	if err != nil {
		return state, err
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, data[headerLen-12:headerLen], data[headerLen:], data[:headerLen])
	if err != nil {
		return state, errors.New("Неверный пароль копии или файл повреждён")
	}
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if d.Decode(&state) != nil || d.Decode(new(any)) != io.EOF {
		return state, errors.New("Неподдерживаемые данные резервной копии")
	}
	if err = validateBackupState(state); err != nil {
		return State{}, err
	}
	return state, nil
}
func validateBackupState(s State) error {
	bad := errors.New("Резервная копия содержит неподдерживаемые настройки")
	salt, e1 := base64.StdEncoding.DecodeString(s.PasswordSalt)
	hash, e2 := base64.StdEncoding.DecodeString(s.PasswordHash)
	if e1 != nil || e2 != nil || len(salt) != 16 || len(hash) != 32 || len(s.Sources) > 32 {
		return bad
	}
	if s.FailureMode != "" && s.FailureMode != "block" && s.FailureMode != "direct" && s.FailureMode != "reconnect" {
		return bad
	}
	seen := map[string]bool{}
	for _, src := range s.Sources {
		if len(src.ID) != 16 || len(src.Profiles) > 1000 {
			return bad
		}
		if seen[src.ID] {
			return bad
		}
		seen[src.ID] = true
		for _, p := range src.Profiles {
			if len(p.ID) != 32 || len(p.Members) > 0 {
				return bad
			}
			if p.Supported && validOut(p.Out) != nil {
				return bad
			}
		}
	}
	if s.Active != nil && (!s.Active.Supported || validOut(s.Active.Out) != nil) {
		return bad
	}
	return nil
}

func (a *App) backupAPI(w http.ResponseWriter, r *http.Request) {
	a.backupOnce.Do(func() { a.backupGate = make(chan struct{}, 1) })
	select {
	case a.backupGate <- struct{}{}:
		defer func() { <-a.backupGate }()
	default:
		respond(w, 429, M{"error": "Операция с резервной копией уже выполняется"})
		return
	}
	var in struct {
		Password string `json:"password"`
		Backup   string `json:"backup,omitempty"`
	}
	if r.Header.Get("Content-Type") != "application/json" {
		fail(w, errors.New("Нужен JSON"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, errors.New("Неверный запрос резервной копии"))
		return
	}
	if strings.HasSuffix(r.URL.Path, "/export") {
		a.mu.Lock()
		snapshot := copyState(a.store.State)
		a.mu.Unlock()
		data, err := encryptBackup(snapshot, in.Password)
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="axvpn-backup.axb"`)
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	data, err := base64.StdEncoding.DecodeString(in.Backup)
	if err != nil {
		fail(w, errors.New("Неверный файл резервной копии"))
		return
	}
	restored, err := decryptBackup(data, in.Password)
	if err != nil {
		fail(w, err)
		return
	}
	a.mu.Lock()
	if a.busy || a.checking {
		a.mu.Unlock()
		respond(w, 409, M{"error": "Дождитесь завершения текущей операции"})
		return
	}
	a.busy = true
	if a.monitorCancel != nil {
		a.monitorCancel()
	}
	a.operation = OperationStatus{Phase: "restoring", Started: time.Now().UTC().Format(time.RFC3339)}
	a.mu.Unlock()
	fw := &finishWriter{ResponseWriter: w, finish: func() { a.mu.Lock(); a.busy = false; a.operation = OperationStatus{}; a.mu.Unlock() }}
	w = fw
	defer fw.once.Do(fw.finish)
	if err = a.restoreSnapshot(restored); err != nil {
		fail(w, err)
		return
	}

	respond(w, 200, M{"ok": true, "message": "Копия восстановлена. Текущий пароль панели сохранён. Выберите выход вручную"})
}

func (a *App) restoreSnapshot(restored State) error {
	a.controlMu.Lock()
	defer a.controlMu.Unlock()
	err := a.commitState(func(s *State) error {
		restored.PasswordSalt = s.PasswordSalt
		restored.PasswordHash = s.PasswordHash
		restored.RecoveryPending = true
		*s = restored
		return nil
	})
	if err != nil {
		return err
	}
	a.closeExit()
	a.mu.Lock()
	a.store.RecoveryRequired = true
	a.health = map[string]Health{}
	a.healthRevision++
	a.channel = ChannelStatus{State: "blocked", Error: "Копия восстановлена. Пароль панели сохранён; выберите выход вручную"}
	a.mu.Unlock()
	a.event("backup_restored", "Настройки восстановлены; автоматический запуск VPN заблокирован до ручного выбора")
	return nil
}
