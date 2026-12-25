//go:build windows

package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32Local        = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32Local.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapiProtect(plain []byte) ([]byte, error) {
	inBlob := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	var outBlob dataBlob
	const cryptProtectUIForbidden = 0x01
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	res := make([]byte, outBlob.cbData)
	copy(res, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return res, nil
}

func dpapiUnprotect(protected []byte) ([]byte, error) {
	inBlob := dataBlob{cbData: uint32(len(protected)), pbData: &protected[0]}
	var outBlob dataBlob
	const cryptProtectUIForbidden = 0x01
	r1, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	res := make([]byte, outBlob.cbData)
	copy(res, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return res, nil
}

func LoadOrCreateMasterKey(storageDir string) ([]byte, error) {
	if err := os.MkdirAll(storageDir, 0700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(storageDir, "master.dpapi")
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) > 0 {
		key, err := dpapiUnprotect(raw)
		if err == nil && len(key) == 32 {
			return key, nil
		}
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	protected, err := dpapiProtect(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, protected, 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func DefaultVaultDir() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		home, _ := os.UserHomeDir()
		appData = filepath.Join(home, "AppData", "Roaming")
	}
	return filepath.Join(appData, "OfflinePassGen")
}
