//go:build windows

package main

import (
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	user32                       = syscall.NewLazyDLL("user32.dll")
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procOpenClipboard            = user32.NewProc("OpenClipboard")
	procCloseClipboard           = user32.NewProc("CloseClipboard")
	procEmptyClipboard           = user32.NewProc("EmptyClipboard")
	procSetClipboardData         = user32.NewProc("SetClipboardData")
	procRegisterClipboardFormatW = user32.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc              = kernel32.NewProc("GlobalAlloc")
	procGlobalLock               = kernel32.NewProc("GlobalLock")
	procGlobalUnlock             = kernel32.NewProc("GlobalUnlock")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

type ClipboardGuard struct {
	mu       sync.Mutex
	deadline time.Time
	active   bool
	stopCh   chan struct{}
}

func NewClipboardGuard() *ClipboardGuard {
	return &ClipboardGuard{}
}

func registerClipFormat(name string) uintptr {
	ptr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	r, _, _ := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(ptr)))
	return r
}

func setGlobalBytes(format uintptr, data []byte) {
	if format == 0 || len(data) == 0 {
		return
	}
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), len(data)), data)
	procGlobalUnlock.Call(hMem)
	procSetClipboardData.Call(format, hMem)
}

func writeWindowsSensitiveClipboard(secret string) error {
	// Retry briefly in case another app temporarily holds clipboard lock.
	var opened bool
	for i := 0; i < 10; i++ {
		r, _, _ := procOpenClipboard.Call(0)
		if r != 0 {
			opened = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !opened {
		return syscall.ERROR_ACCESS_DENIED
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()

	// Write UTF-16LE NUL-terminated string
	u16 := utf16.Encode([]rune(secret + "\x00"))
	rawText := make([]byte, len(u16)*2)
	for i, v := range u16 {
		rawText[i*2] = byte(v)
		rawText[i*2+1] = byte(v >> 8)
	}
	setGlobalBytes(cfUnicodeText, rawText)

	// Mark sensitive so Windows 10/11 Win+V History and Cloud Clipboard do not retain it.
	zeroDword := []byte{0, 0, 0, 0}
	if f := registerClipFormat("ExcludeClipboardContentFromMonitorProcessing"); f != 0 {
		setGlobalBytes(f, zeroDword)
	}
	if f := registerClipFormat("CanIncludeInClipboardHistory"); f != 0 {
		setGlobalBytes(f, zeroDword)
	}
	if f := registerClipFormat("CanUploadClipboardData"); f != 0 {
		setGlobalBytes(f, zeroDword)
	}
	return nil
}

func wipeWindowsClipboard() {
	for i := 0; i < 10; i++ {
		r, _, _ := procOpenClipboard.Call(0)
		if r != 0 {
			procEmptyClipboard.Call()
			procCloseClipboard.Call()
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func (g *ClipboardGuard) CopySensitive(secret string, autoClearSeconds int) error {
	if err := writeWindowsSensitiveClipboard(secret); err != nil {
		return err
	}
	if autoClearSeconds < 5 {
		autoClearSeconds = 5
	}

	g.mu.Lock()
	if g.stopCh != nil {
		close(g.stopCh)
	}
	stopCh := make(chan struct{})
	g.stopCh = stopCh
	g.deadline = time.Now().Add(time.Duration(autoClearSeconds) * time.Second)
	g.active = true
	g.mu.Unlock()

	go func(ch chan struct{}, deadline time.Time) {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-timer.C:
			wipeWindowsClipboard()
			g.mu.Lock()
			if g.stopCh == ch {
				g.active = false
				g.stopCh = nil
			}
			g.mu.Unlock()
		case <-ch:
		}
	}(stopCh, g.deadline)

	return nil
}

func (g *ClipboardGuard) ClearNow() {
	g.mu.Lock()
	if g.stopCh != nil {
		close(g.stopCh)
		g.stopCh = nil
	}
	g.active = false
	g.mu.Unlock()
	wipeWindowsClipboard()
}

func (g *ClipboardGuard) ClearIfActive() {
	g.mu.Lock()
	wasActive := g.active
	g.mu.Unlock()
	if wasActive {
		g.ClearNow()
	}
}

func (g *ClipboardGuard) RemainingSeconds() *int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active {
		return nil
	}
	rem := int(time.Until(g.deadline).Seconds() + 0.99)
	if rem <= 0 {
		return nil
	}
	return &rem
}
