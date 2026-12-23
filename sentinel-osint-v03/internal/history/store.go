package history

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinel-osint/tui"
)

type Entry struct {
	At     time.Time `json:"at"`
	Module string    `json:"module"`
	Target string    `json:"target"`
}

type Store struct {
	path string
	mu   sync.Mutex
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func NewDefaultStore() *Store {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return &Store{path: "history.jsonl"}
	}
	return &Store{
		path: filepath.Join(home, ".local", "share", "sentinel-osint", "history.jsonl"),
	}
}

func (s *Store) Append(ctx context.Context, entry tui.HistoryEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.path == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	rec := Entry{
		At:     entry.At.UTC(),
		Module: entry.Module,
		Target: entry.Target,
	}
	return json.NewEncoder(f).Encode(rec)
}

func (s *Store) List(ctx context.Context) ([]tui.HistoryEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.path == "" {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []tui.HistoryEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var rec Entry
		if err := json.Unmarshal(scanner.Bytes(), &rec); err == nil {
			out = append(out, tui.HistoryEntry{
				At:     rec.At,
				Module: rec.Module,
				Target: rec.Target,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
