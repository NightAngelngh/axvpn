package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

type MutationInput struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	Text string `json:"text"`
}
type finishWriter struct {
	http.ResponseWriter
	once   sync.Once
	finish func()
}

func (w *finishWriter) WriteHeader(code int) { w.once.Do(w.finish); w.ResponseWriter.WriteHeader(code) }
func (w *finishWriter) Write(b []byte) (int, error) {
	w.once.Do(w.finish)
	return w.ResponseWriter.Write(b)
}

func (a *App) importSource(ctx context.Context, in MutationInput, refresh bool) (M, error) {
	id := token()[:16]
	name := safeName(in.Name)
	rawURL := in.URL
	if refresh {
		a.mu.Lock()
		found := false
		for _, src := range a.store.State.Sources {
			if src.ID == in.ID && src.URL != "" {
				id = src.ID
				name = src.Name
				rawURL = src.URL
				found = true
				break
			}
		}
		a.mu.Unlock()
		if !found {
			return nil, errors.New("У этой группы нет URL подписки")
		}
	}
	text := []byte(in.Text)
	if rawURL != "" {
		a.phase("fetching")
		fetch := a.fetch
		if fetch == nil {
			fetch = fetchSubscription
		}
		var err error
		text, err = fetch(ctx, rawURL)
		if err != nil {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, errors.New("Импорт отменён по тайм-ауту; прежняя подписка сохранена")
	}
	a.phase("parsing")
	ps, dups, err := parseProfiles(text, id)
	if err != nil {
		return nil, err
	}
	src := Source{ID: id, Name: name, URL: rawURL, Updated: time.Now().UTC().Format(time.RFC3339), Profiles: ps, Duplicates: dups}
	a.phase("saving")
	err = a.commitState(func(s *State) error {
		if ctx.Err() != nil {
			return errors.New("Импорт отменён; прежняя подписка сохранена")
		}
		if refresh {
			for i := range s.Sources {
				if s.Sources[i].ID == id {
					s.Sources[i] = src
					return nil
				}
			}
			return errors.New("Подписка больше не существует")
		}
		if len(s.Sources) >= 32 {
			return errors.New("Лимит 32 подписки/группы")
		}
		// Repeated browser submits must not create a second copy after a lost reply.
		if rawURL != "" {
			for _, existing := range s.Sources {
				if existing.URL == rawURL {
					return errors.New("Эта подписка уже добавлена. Используйте «Обновить»")
				}
			}
		}
		s.Sources = append(s.Sources, src)
		return nil
	})
	if err != nil {
		return nil, err
	}
	a.event("subscription_saved", "Подписка сохранена; выбранный выход не изменён")
	return M{"ok": true, "count": len(ps), "duplicates": dups}, nil
}

func (a *App) importRequest(w http.ResponseWriter, r *http.Request, in MutationInput) bool {
	refresh := r.URL.Path == "/api/refresh"
	if strings.Contains(r.Header.Get("Prefer"), "respond-async") {
		done := make(chan struct{})
		a.mu.Lock()
		a.operationDone = done
		a.operation = OperationStatus{Phase: "fetching", Started: time.Now().UTC().Format(time.RFC3339)}
		a.lastError = ""
		a.mu.Unlock()
		go func() {
			ctx, cancel := context.WithTimeout(a.context(), 30*time.Second)
			defer cancel()
			_, err := a.importSource(ctx, in, refresh)
			a.mu.Lock()
			if err != nil {
				a.lastError = err.Error()
			}
			a.busy = false
			a.operation = OperationStatus{}
			close(done)
			a.mu.Unlock()
		}()
		respond(w, 202, M{"ok": true, "operation": "import"})
		return true
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	result, err := a.importSource(ctx, in, refresh)
	if err != nil {
		fail(w, err)
	} else {
		respond(w, 200, result)
	}
	return false
}
