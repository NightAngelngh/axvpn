package main

import (
	"errors"

	"syscall"
)

// Published profile graphs are immutable. Only the slice and active descriptor
// need copying; writers are serialized independently of API readers.
func copyState(s State) State {
	s.Sources = append([]Source{}, s.Sources...)
	if s.Active != nil {
		p := *s.Active
		s.Active = &p
	}
	return s
}

func (a *App) commitState(edit func(*State) error) error {
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	a.mu.Lock()
	if a.store == nil {
		a.mu.Unlock()
		return errors.New("Хранилище недоступно")
	}
	next := copyState(a.store.State)
	shadow := *a.store
	a.mu.Unlock()
	if err := edit(&next); err != nil {
		return err
	}
	shadow.State = next
	if err := shadow.Save(); err != nil {
		return &stateSaveError{err}
	}
	a.mu.Lock()
	a.store.State = next
	a.store.Warning = shadow.Warning
	a.cache = nil
	a.revision++
	a.mu.Unlock()
	return nil
}

func storageMessage(err error) string {
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return "На постоянном диске закончилось место"
	case errors.Is(err, syscall.EROFS):
		return "Постоянное хранилище доступно только для чтения"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "Нет прав записи в постоянное хранилище"
	default:
		return "Не удалось сохранить настройки; проверьте хранилище и его лимит 2 МиБ"
	}
}

type stateSaveError struct{ err error }

func (e *stateSaveError) Error() string { return storageMessage(e.err) }
func (e *stateSaveError) Unwrap() error { return e.err }
