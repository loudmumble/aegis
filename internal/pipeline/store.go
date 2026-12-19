package pipeline

import (
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/store"
)

// OpenStore opens the SQLite store at path, or an in-memory store when path is empty.
func OpenStore(path string) (engine.Store, error) {
	if path == "" {
		return engine.NewMemStore(), nil
	}
	return store.Open(path)
}
