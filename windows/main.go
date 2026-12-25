package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

//go:embed ui/index.html
var embeddedUI embed.FS

type AppServer struct {
	repo      *LocalRepository
	sync      *P2pSyncEngine
	clipboard *ClipboardGuard
	token     string
	quitCh    chan struct{}
}

func randomHexToken(n int) string {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}

func (a *AppServer) authOK(r *http.Request) bool {
	tok := r.Header.Get("X-Vault-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	return len(tok) == len(a.token) && subtle.ConstantTimeCompare([]byte(tok), []byte(a.token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *AppServer) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !a.authOK(r) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		htmlBytes, err := embeddedUI.ReadFile("ui/index.html")
		if err != nil {
			http.Error(w, "UI missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(htmlBytes)
	})

	api := func(path string, fn func(http.ResponseWriter, *http.Request)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !a.authOK(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			fn(w, r)
		})
	}

	api("/api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"records":            a.repo.VisibleRecords(),
			"files":              a.repo.VisibleFiles(),
			"settings":           a.repo.Settings(),
			"syncStatus":         a.sync.Status(),
			"clipboardRemaining": a.clipboard.RemainingSeconds(),
			"stateHash":          a.repo.ComputeStateHash(),
		})
	})

	api("/api/generate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var req struct {
			Config PasswordConfig `json:"config"`
			Save   bool           `json:"save"`
			Note   string         `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		pwd, strength, err := GeneratePassword(req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_ = a.repo.UpdateSettings(func(s *AppSettings) {
			s.DefaultLength = req.Config.Length
			s.IncludeUppercase = req.Config.IncludeUppercase
			s.IncludeLowercase = req.Config.IncludeLowercase
			s.IncludeDigits = req.Config.IncludeDigits
			s.IncludeSymbols = req.Config.IncludeSymbols
			s.ExcludeAmbiguous = req.Config.ExcludeAmbiguous
		})

		now := time.Now().UnixMilli()
		rec := PasswordRecord{
			ID:              NewUUID(),
			Password:        pwd,
			Label:           strings.TrimSpace(req.Note),
			CreatedAtMillis: now,
			UpdatedAtMillis: now,
			Length:          len(pwd),
			EntropyBits:     strength.EntropyBits,
			CharsetSummary:  req.Config.CharsetSummary(),
			Deleted:         false,
		}
		if req.Save {
			if err := a.repo.SaveRecord(rec); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"record":   rec,
			"strength": strength,
			"saved":    req.Save,
		})
	})

	api("/api/records/save", func(w http.ResponseWriter, r *http.Request) {
		var rec PasswordRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil || rec.Password == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "密码不能为空"})
			return
		}
		if rec.ID == "" {
			rec.ID = NewUUID()
		}
		now := time.Now().UnixMilli()
		if rec.CreatedAtMillis == 0 {
			rec.CreatedAtMillis = now
		}
		rec.UpdatedAtMillis = now
		rec.Label = strings.TrimSpace(rec.Label)
		rec.Length = len(rec.Password)
		if rec.EntropyBits <= 0 {
			pool, summary := summarizePasswordContent(rec.Password)
			rec.EntropyBits = EvaluateStrength(rec.Password, pool).EntropyBits
			if rec.CharsetSummary == "" {
				rec.CharsetSummary = summary
			}
		}
		if err := a.repo.SaveRecord(rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": rec.ID})
	})

	api("/api/records/update", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID       string `json:"id"`
			Label    string `json:"label"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "密码不能为空"})
			return
		}
		pool, summary := summarizePasswordContent(req.Password)
		entropy := EvaluateStrength(req.Password, pool).EntropyBits
		_ = a.repo.UpdateRecord(req.ID, req.Label, req.Password, entropy, summary)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/records/label", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		_ = a.repo.UpdateRecordLabel(req.ID, req.Label)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/records/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		_ = a.repo.DeleteRecord(req.ID)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/records/clear", func(w http.ResponseWriter, r *http.Request) {
		_ = a.repo.ClearAllRecords()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/clipboard/copy", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Secret string `json:"secret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		timeout := a.repo.Settings().ClipboardAutoClearSeconds
		if err := a.clipboard.CopySensitive(req.Secret, timeout); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "timeout": timeout})
	})

	api("/api/clipboard/clear", func(w http.ResponseWriter, r *http.Request) {
		a.clipboard.ClearNow()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/files/import", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(maxVaultFileBytes + 1024*1024); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "文件过大（最大 25 MB）"})
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少文件"})
			return
		}
		defer file.Close()

		data, err := io.ReadAll(io.LimitReader(file, maxVaultFileBytes+1))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if len(data) > maxVaultFileBytes {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "单文件不能超过 25 MB"})
			return
		}
		mimeType := header.Header.Get("Content-Type")
		if mimeType == "" || mimeType == "application/octet-stream" {
			if extMime := mime.TypeByExtension(filepath.Ext(header.Filename)); extMime != "" {
				mimeType = extMime
			}
		}
		rec, err := a.repo.ImportFile(header.Filename, mimeType, data)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rec)
	})

	api("/api/files/content", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		download := r.URL.Query().Get("download") == "1"
		data, meta, err := a.repo.ReadFileBytes(id)
		if err != nil || meta == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", meta.MimeType)
		if download {
			w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(meta.Name))
		}
		_, _ = w.Write(data)
	})

	api("/api/files/rename", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		_ = a.repo.RenameFile(req.ID, req.Name)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/files/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		_ = a.repo.DeleteFile(req.ID)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			AutoSaveEnabled           *bool   `json:"autoSaveEnabled"`
			ClipboardAutoClearSeconds *int    `json:"clipboardAutoClearSeconds"`
			ClearClipboardOnExit      *bool   `json:"clearClipboardOnExit"`
			MaskPasswordsInHistory    *bool   `json:"maskPasswordsInHistory"`
			SyncEnabled               *bool   `json:"syncEnabled"`
			SyncPassphrase            *string `json:"syncPassphrase"`
			DeviceName                *string `json:"deviceName"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}

		syncChanged := false
		_ = a.repo.UpdateSettings(func(s *AppSettings) {
			if req.AutoSaveEnabled != nil {
				s.AutoSaveEnabled = *req.AutoSaveEnabled
			}
			if req.ClipboardAutoClearSeconds != nil && *req.ClipboardAutoClearSeconds >= 5 {
				s.ClipboardAutoClearSeconds = *req.ClipboardAutoClearSeconds
			}
			if req.ClearClipboardOnExit != nil {
				s.ClearClipboardOnExit = *req.ClearClipboardOnExit
			}
			if req.MaskPasswordsInHistory != nil {
				s.MaskPasswordsInHistory = *req.MaskPasswordsInHistory
			}
			if req.SyncEnabled != nil {
				s.SyncEnabled = *req.SyncEnabled
				syncChanged = true
			}
			if req.SyncPassphrase != nil {
				s.SyncPassphrase = strings.TrimSpace(*req.SyncPassphrase)
				syncChanged = true
			}
			if req.DeviceName != nil && strings.TrimSpace(*req.DeviceName) != "" {
				s.DeviceName = strings.TrimSpace(*req.DeviceName)
				syncChanged = true
			}
		})

		if syncChanged {
			s := a.repo.Settings()
			a.sync.Reconfigure(s.SyncEnabled, s.SyncPassphrase, s.DeviceID, s.DeviceName)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"settings":   a.repo.Settings(),
			"syncStatus": a.sync.Status(),
		})
	})

	api("/api/sync/random-passphrase", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"passphrase": GeneratePairingPassphrase()})
	})

	api("/api/sync/trigger", func(w http.ResponseWriter, r *http.Request) {
		a.sync.TriggerImmediateSync()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	api("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		go func() {
			time.Sleep(150 * time.Millisecond)
			select {
			case <-a.quitCh:
			default:
				close(a.quitCh)
			}
		}()
	})

	return mux
}

func main() {
	vaultDir := DefaultVaultDir()
	masterKey, err := LoadOrCreateMasterKey(vaultDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize keystore: %v\n", err)
		os.Exit(1)
	}

	repo, err := NewLocalRepository(vaultDir, masterKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to open local vault: %v\n", err)
		os.Exit(1)
	}

	syncEngine := NewP2pSyncEngine(repo, "windows", defaultDiscoveryPort, defaultTCPPort)
	repo.SetMutationHook(syncEngine.NotifyLocalChanged)

	s := repo.Settings()
	if s.SyncEnabled && len(strings.TrimSpace(s.SyncPassphrase)) >= 4 {
		syncEngine.Reconfigure(true, s.SyncPassphrase, s.DeviceID, s.DeviceName)
	}

	clip := NewClipboardGuard()
	app := &AppServer{
		repo:      repo,
		sync:      syncEngine,
		clipboard: clip,
		token:     randomHexToken(24),
		quitCh:    make(chan struct{}),
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to bind loopback UI server: %v\n", err)
		os.Exit(1)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	uiURL := fmt.Sprintf("http://127.0.0.1:%d/?token=%s", port, app.token)

	srv := &http.Server{Handler: app.routes()}
	go func() {
		_ = srv.Serve(ln)
	}()

	launchDesktopWindow(uiURL)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-app.quitCh:
	}

	if repo.Settings().ClearClipboardOnExit {
		clip.ClearIfActive()
	}
	syncEngine.Stop()
	_ = srv.Close()
}
