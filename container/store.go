package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type State struct {
	Sources         []Source `json:"sources"`
	Active          *Profile `json:"active,omitempty"`
	PasswordSalt    string   `json:"passwordSalt"`
	PasswordHash    string   `json:"passwordHash"`
	FailureMode     string   `json:"failureMode,omitempty"`
	RecoveryPending bool     `json:"recoveryPending,omitempty"`
}
type Store struct {
	Dir              string
	Key              []byte
	State            State
	Warning          string
	RecoveryRequired bool
	syncDir          func(string) error // Injectable filesystem boundary for failure tests.
}

// A successful rename is the commit point. A later directory fsync error must
// never be reported as an aborted transaction: callers would roll back memory
// and the engine while the committed file already contains the new choice.
type committedFileError struct{ error }

func random(n int) []byte {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}
func token() string { return base64.RawURLEncoding.EncodeToString(random(32)) }
func atomicFile(path string, b []byte) error {
	return atomicFileSync(path, b, syncParent)
}
func atomicFileSync(path string, b []byte, syncDir func(string) error) error {
	f, e := os.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(path+".new", path); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(path)); e != nil {
		return &committedFileError{e}
	}
	return nil
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("Файл хранилища превышает лимит")
	}
	return b, nil
}
func openStore(dir, keyPath, password string) (*Store, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	if keyPath == "" {
		keyPath = filepath.Join(dir, "master.key")
	}
	key, e := readLimitedFile(keyPath, 32)
	if os.IsNotExist(e) {
		for _, name := range []string{"state.enc", "state.prev"} {
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				return nil, errors.New("Отсутствует master.key существующего хранилища; восстановите ключ из резервной копии")
			}
		}
		key = random(32)
		if e = atomicFile(keyPath, key); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	if len(key) != 32 {
		return nil, errors.New("Master key должен содержать 32 байта")
	}
	s := &Store{Dir: dir, Key: key}
	decodeState := func(data []byte) error {
		c, _ := aes.NewCipher(key)
		a, _ := cipher.NewGCM(c)
		if len(data) < a.NonceSize() {
			return errors.New("Повреждено хранилище")
		}
		plain, e := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], []byte("axvpn-state-v1"))
		if e != nil {
			return errors.New("Не удалось открыть хранилище")
		}
		var next State
		if e = json.Unmarshal(plain, &next); e != nil {
			return e
		}
		s.State = next
		return nil
	}
	data, e := readLimitedFile(filepath.Join(dir, "state.enc"), maxImport+64)
	if e == nil {
		e = decodeState(data)
		if e == nil {
			if s.State.RecoveryPending {
				s.RecoveryRequired = true
				s.Warning = "Восстановлена резервная версия настроек; выберите выход вручную"
			}
			return s, nil
		}
	}
	backup, backupErr := readLimitedFile(filepath.Join(dir, "state.prev"), maxImport+64)
	if backupErr == nil && decodeState(backup) == nil {
		s.Warning = "Основное хранилище повреждено или отсутствует: восстановлена предыдущая сохранённая версия"
		s.RecoveryRequired = true
		s.State.RecoveryPending = true
		return s, nil
	}
	if backupErr == nil || !os.IsNotExist(backupErr) {
		return nil, errors.New("Не удалось открыть основное и резервное хранилище")
	}
	if !os.IsNotExist(e) {
		return nil, e
	}
	if password == "" {
		password = "admin"
	}
	salt := random(16)
	dk, e := pbkdf2.Key(sha256.New, password, salt, 210000, 32)
	if e != nil {
		return nil, e
	}
	s.State = State{Sources: []Source{}, PasswordSalt: base64.StdEncoding.EncodeToString(salt), PasswordHash: base64.StdEncoding.EncodeToString(dk)}
	return s, s.Save()
}
func (s *Store) Save() error {
	b, e := json.Marshal(s.State)
	if e != nil {
		return e
	}
	if len(b) > maxImport {
		return errors.New("Лимит постоянного хранилища 2 МиБ")
	}
	c, _ := aes.NewCipher(s.Key)
	a, _ := cipher.NewGCM(c)
	n := random(a.NonceSize())
	b = a.Seal(n, n, b, []byte("axvpn-state-v1"))
	path := filepath.Join(s.Dir, "state.enc")
	// Preserve one authenticated previous generation. Never replace a valid
	// recovery copy with a damaged primary after recovery.
	syncDir := s.syncDir
	if syncDir == nil {
		syncDir = syncParent
	}
	if old, err := readLimitedFile(path, maxImport+64); err == nil && len(old) >= a.NonceSize() {
		if _, err = a.Open(nil, old[:a.NonceSize()], old[a.NonceSize():], []byte("axvpn-state-v1")); err == nil {
			if err = atomicFileSync(filepath.Join(s.Dir, "state.prev"), old, syncDir); err != nil {
				return fmt.Errorf("Не удалось сохранить резервную версию настроек: %w", err)
			}
		}
	}
	e = atomicFileSync(path, b, syncDir)
	var committed *committedFileError
	if errors.As(e, &committed) {
		s.Warning = "Настройки записаны, но синхронизация диска не подтверждена. Не отключайте питание; проверьте хранилище"
		return nil
	}
	if e == nil {
		if s.State.RecoveryPending {
			s.Warning = "Восстановлена резервная версия настроек; выберите выход вручную"
		} else {
			s.Warning = ""
		}
	}
	return e
}
func (s *Store) Password(p string) bool {
	salt, _ := base64.StdEncoding.DecodeString(s.State.PasswordSalt)
	want, _ := base64.StdEncoding.DecodeString(s.State.PasswordHash)
	got, e := pbkdf2.Key(sha256.New, p, salt, 210000, 32)
	return e == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Store) ChangePassword(p string) error {
	if len(p) < 4 || len(p) > 256 {
		return errors.New("Пароль должен содержать от 4 до 256 байт")
	}
	salt := random(16)
	dk, e := pbkdf2.Key(sha256.New, p, salt, 210000, 32)
	if e != nil {
		return e
	}
	oldSalt, oldHash := s.State.PasswordSalt, s.State.PasswordHash
	s.State.PasswordSalt = base64.StdEncoding.EncodeToString(salt)
	s.State.PasswordHash = base64.StdEncoding.EncodeToString(dk)
	if e = s.Save(); e != nil {
		s.State.PasswordSalt, s.State.PasswordHash = oldSalt, oldHash
	}
	return e
}
