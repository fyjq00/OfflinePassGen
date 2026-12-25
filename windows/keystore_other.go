//go:build !windows

package main

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
)

func LoadOrCreateMasterKey(storageDir string) ([]byte, error) {
	if err := os.MkdirAll(storageDir, 0700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(storageDir, "master.key")
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) == 32 {
		return raw, nil
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, key, 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func DefaultVaultDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".offlinepassgen")
}
