//go:build !windows

package main

import (
	"sync"
	"time"
)

type ClipboardGuard struct {
	mu       sync.Mutex
	deadline time.Time
	active   bool
	lastCopy string
	stopCh   chan struct{}
}

func NewClipboardGuard() *ClipboardGuard {
	return &ClipboardGuard{}
}

func (g *ClipboardGuard) CopySensitive(secret string, autoClearSeconds int) error {
	if autoClearSeconds < 5 {
		autoClearSeconds = 5
	}
	g.mu.Lock()
	if g.stopCh != nil {
		close(g.stopCh)
	}
	ch := make(chan struct{})
	g.stopCh = ch
	g.lastCopy = secret
	g.deadline = time.Now().Add(time.Duration(autoClearSeconds) * time.Second)
	g.active = true
	g.mu.Unlock()

	go func(stop chan struct{}, dl time.Time) {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		select {
		case <-t.C:
			g.mu.Lock()
			if g.stopCh == stop {
				g.lastCopy = ""
				g.active = false
				g.stopCh = nil
			}
			g.mu.Unlock()
		case <-stop:
		}
	}(ch, g.deadline)
	return nil
}

func (g *ClipboardGuard) ClearNow() {
	g.mu.Lock()
	if g.stopCh != nil {
		close(g.stopCh)
		g.stopCh = nil
	}
	g.lastCopy = ""
	g.active = false
	g.mu.Unlock()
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
