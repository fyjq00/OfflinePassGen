package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxVaultFileBytes = 25 * 1024 * 1024 // 25 MB

type PasswordRecord struct {
	ID              string  `json:"id"`
	Password        string  `json:"password"`
	Label           string  `json:"label"`
	CreatedAtMillis int64   `json:"createdAtMillis"`
	UpdatedAtMillis int64   `json:"updatedAtMillis"`
	Length          int     `json:"length"`
	EntropyBits     float64 `json:"entropyBits"`
	CharsetSummary  string  `json:"charsetSummary"`
	Deleted         bool    `json:"deleted"`
}

type VaultFileRecord struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	MimeType        string `json:"mimeType"`
	SizeBytes       int64  `json:"sizeBytes"`
	SHA256          string `json:"sha256"`
	CreatedAtMillis int64  `json:"createdAtMillis"`
	UpdatedAtMillis int64  `json:"updatedAtMillis"`
	Deleted         bool   `json:"deleted"`
}

type VaultPayload struct {
	SchemaVersion int               `json:"schemaVersion"`
	Records       []PasswordRecord  `json:"records"`
	Files         []VaultFileRecord `json:"files"`
}

type AppSettings struct {
	AutoSaveEnabled           bool   `json:"autoSaveEnabled"`
	ClipboardAutoClearSeconds int    `json:"clipboardAutoClearSeconds"`
	ClearClipboardOnExit      bool   `json:"clearClipboardOnExit"`
	MaskPasswordsInHistory    bool   `json:"maskPasswordsInHistory"`
	DefaultLength             int    `json:"defaultLength"`
	IncludeUppercase          bool   `json:"includeUppercase"`
	IncludeLowercase          bool   `json:"includeLowercase"`
	IncludeDigits             bool   `json:"includeDigits"`
	IncludeSymbols            bool   `json:"includeSymbols"`
	ExcludeAmbiguous          bool   `json:"excludeAmbiguous"`
	SyncEnabled               bool   `json:"syncEnabled"`
	SyncPassphrase            string `json:"syncPassphrase"`
	DeviceID                  string `json:"deviceId"`
	DeviceName                string `json:"deviceName"`
}

func defaultAppSettings() AppSettings {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "Windows-PC"
	}
	return AppSettings{
		AutoSaveEnabled:           true,
		ClipboardAutoClearSeconds: 30,
		ClearClipboardOnExit:      true,
		MaskPasswordsInHistory:    true,
		DefaultLength:             20,
		IncludeUppercase:          true,
		IncludeLowercase:          true,
		IncludeDigits:             true,
		IncludeSymbols:            true,
		ExcludeAmbiguous:          false,
		SyncEnabled:               false,
		SyncPassphrase:            "",
		DeviceID:                  NewUUID(),
		DeviceName:                host,
	}
}

type LocalRepository struct {
	mu           sync.Mutex
	storageDir   string
	vaultFiles   string
	masterKey    []byte
	allRecords   []PasswordRecord
	allFiles     []VaultFileRecord
	settings     AppSettings
	onLocalMut   func()
	safeIDRegexp *regexp.Regexp
}

func NewLocalRepository(storageDir string, masterKey []byte) (*LocalRepository, error) {
	filesDir := filepath.Join(storageDir, "vault_files")
	if err := os.MkdirAll(filesDir, 0700); err != nil {
		return nil, err
	}
	repo := &LocalRepository{
		storageDir:   storageDir,
		vaultFiles:   filesDir,
		masterKey:    masterKey,
		settings:     defaultAppSettings(),
		safeIDRegexp: regexp.MustCompile(`[^a-zA-Z0-9_-]`),
	}
	repo.loadLocked()
	return repo, nil
}

func (r *LocalRepository) SetMutationHook(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onLocalMut = fn
}

func (r *LocalRepository) notifyMutation() {
	r.mu.Lock()
	fn := r.onLocalMut
	r.mu.Unlock()
	if fn != nil {
		go fn()
	}
}

func (r *LocalRepository) loadLocked() {
	vaultPath := filepath.Join(r.storageDir, "vault.enc")
	if raw, err := os.ReadFile(vaultPath); err == nil {
		if plain, err := DecryptLocalVault(r.masterKey, raw); err == nil {
			var p VaultPayload
			if json.Unmarshal(plain, &p) == nil {
				r.allRecords = p.Records
				r.allFiles = p.Files
			}
		}
	}

	settingsPath := filepath.Join(r.storageDir, "settings.enc")
	if raw, err := os.ReadFile(settingsPath); err == nil {
		if plain, err := DecryptLocalVault(r.masterKey, raw); err == nil {
			var s AppSettings
			if json.Unmarshal(plain, &s) == nil {
				if s.DeviceID == "" {
					s.DeviceID = NewUUID()
				}
				if s.DefaultLength < 8 || s.DefaultLength > 64 {
					s.DefaultLength = 20
				}
				if s.ClipboardAutoClearSeconds < 5 {
					s.ClipboardAutoClearSeconds = 30
				}
				r.settings = s
			}
		}
	} else {
		_ = r.persistSettingsLocked()
	}
}

func (r *LocalRepository) writeAtomic(target string, data []byte) error {
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, target)
}

func (r *LocalRepository) persistVaultLocked() error {
	payload := VaultPayload{
		SchemaVersion: 2,
		Records:       r.allRecords,
		Files:         r.allFiles,
	}
	if payload.Records == nil {
		payload.Records = []PasswordRecord{}
	}
	if payload.Files == nil {
		payload.Files = []VaultFileRecord{}
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer func() {
		for i := range plain {
			plain[i] = 0
		}
	}()
	enc, err := EncryptLocalVault(r.masterKey, plain)
	if err != nil {
		return err
	}
	return r.writeAtomic(filepath.Join(r.storageDir, "vault.enc"), enc)
}

func (r *LocalRepository) persistSettingsLocked() error {
	plain, err := json.Marshal(r.settings)
	if err != nil {
		return err
	}
	enc, err := EncryptLocalVault(r.masterKey, plain)
	if err != nil {
		return err
	}
	return r.writeAtomic(filepath.Join(r.storageDir, "settings.enc"), enc)
}

func (r *LocalRepository) fileBlobPath(id string) string {
	safe := r.safeIDRegexp.ReplaceAllString(id, "_")
	return filepath.Join(r.vaultFiles, safe+".enc")
}

func (r *LocalRepository) VisibleRecords() []PasswordRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PasswordRecord, 0, len(r.allRecords))
	for _, rec := range r.allRecords {
		if !rec.Deleted {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtMillis > out[j].CreatedAtMillis })
	return out
}

func (r *LocalRepository) VisibleFiles() []VaultFileRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]VaultFileRecord, 0, len(r.allFiles))
	for _, f := range r.allFiles {
		if !f.Deleted {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAtMillis > out[j].CreatedAtMillis })
	return out
}

func (r *LocalRepository) Settings() AppSettings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.settings
}

func (r *LocalRepository) UpdateSettings(fn func(*AppSettings)) error {
	r.mu.Lock()
	fn(&r.settings)
	err := r.persistSettingsLocked()
	r.mu.Unlock()
	return err
}

func (r *LocalRepository) SaveRecord(rec PasswordRecord) error {
	now := time.Now().UnixMilli()
	if rec.UpdatedAtMillis < now {
		rec.UpdatedAtMillis = now
	}
	rec.Deleted = false

	r.mu.Lock()
	filtered := make([]PasswordRecord, 0, len(r.allRecords)+1)
	filtered = append(filtered, rec)
	for _, existing := range r.allRecords {
		if existing.ID != rec.ID {
			filtered = append(filtered, existing)
		}
	}
	r.allRecords = filtered
	err := r.persistVaultLocked()
	r.mu.Unlock()
	if err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) UpdateRecordLabel(id, newLabel string) error {
	now := time.Now().UnixMilli()
	trimmed := strings.TrimSpace(newLabel)
	r.mu.Lock()
	changed := false
	for i := range r.allRecords {
		if r.allRecords[i].ID == id && !r.allRecords[i].Deleted {
			r.allRecords[i].Label = trimmed
			r.allRecords[i].UpdatedAtMillis = now
			changed = true
			break
		}
	}
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) UpdateRecord(id, newLabel, newPassword string, entropyBits float64, summary string) error {
	now := time.Now().UnixMilli()
	trimmed := strings.TrimSpace(newLabel)
	r.mu.Lock()
	changed := false
	for i := range r.allRecords {
		if r.allRecords[i].ID == id && !r.allRecords[i].Deleted {
			r.allRecords[i].Label = trimmed
			r.allRecords[i].Password = newPassword
			r.allRecords[i].Length = len(newPassword)
			r.allRecords[i].EntropyBits = entropyBits
			r.allRecords[i].CharsetSummary = summary
			r.allRecords[i].UpdatedAtMillis = now
			changed = true
			break
		}
	}
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) DeleteRecord(id string) error {
	now := time.Now().UnixMilli()
	r.mu.Lock()
	changed := false
	for i := range r.allRecords {
		if r.allRecords[i].ID == id && !r.allRecords[i].Deleted {
			r.allRecords[i].Password = ""
			r.allRecords[i].Label = ""
			r.allRecords[i].UpdatedAtMillis = now
			r.allRecords[i].Deleted = true
			changed = true
			break
		}
	}
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) ClearAllRecords() error {
	now := time.Now().UnixMilli()
	r.mu.Lock()
	changed := false
	for i := range r.allRecords {
		if !r.allRecords[i].Deleted {
			r.allRecords[i].Password = ""
			r.allRecords[i].Label = ""
			r.allRecords[i].UpdatedAtMillis = now
			r.allRecords[i].Deleted = true
			changed = true
		}
	}
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) ImportFile(name, mimeType string, plainBytes []byte) (VaultFileRecord, error) {
	if len(plainBytes) > maxVaultFileBytes {
		return VaultFileRecord{}, errors.New("单文件大小不能超过 25 MB")
	}
	now := time.Now().UnixMilli()
	id := NewUUID()
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = "未命名文件"
	}
	if strings.TrimSpace(mimeType) == "" {
		mimeType = "application/octet-stream"
	}
	rec := VaultFileRecord{
		ID:              id,
		Name:            cleanName,
		MimeType:        mimeType,
		SizeBytes:       int64(len(plainBytes)),
		SHA256:          SHA256Hex(plainBytes),
		CreatedAtMillis: now,
		UpdatedAtMillis: now,
		Deleted:         false,
	}

	enc, err := EncryptLocalVault(r.masterKey, plainBytes)
	if err != nil {
		return VaultFileRecord{}, err
	}

	r.mu.Lock()
	if err := r.writeAtomic(r.fileBlobPath(id), enc); err != nil {
		r.mu.Unlock()
		return VaultFileRecord{}, err
	}
	r.allFiles = append([]VaultFileRecord{rec}, r.allFiles...)
	err = r.persistVaultLocked()
	r.mu.Unlock()
	if err == nil {
		r.notifyMutation()
	}
	return rec, err
}

func (r *LocalRepository) ReadFileBytes(id string) ([]byte, *VaultFileRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var meta *VaultFileRecord
	for i := range r.allFiles {
		if r.allFiles[i].ID == id && !r.allFiles[i].Deleted {
			cp := r.allFiles[i]
			meta = &cp
			break
		}
	}
	raw, err := os.ReadFile(r.fileBlobPath(id))
	if err != nil {
		return nil, meta, err
	}
	plain, err := DecryptLocalVault(r.masterKey, raw)
	return plain, meta, err
}

func (r *LocalRepository) RenameFile(id, newName string) error {
	trimmed := strings.TrimSpace(newName)
	if trimmed == "" {
		return nil
	}
	now := time.Now().UnixMilli()
	r.mu.Lock()
	changed := false
	for i := range r.allFiles {
		if r.allFiles[i].ID == id && !r.allFiles[i].Deleted {
			r.allFiles[i].Name = trimmed
			r.allFiles[i].UpdatedAtMillis = now
			changed = true
			break
		}
	}
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) DeleteFile(id string) error {
	now := time.Now().UnixMilli()
	r.mu.Lock()
	changed := false
	for i := range r.allFiles {
		if r.allFiles[i].ID == id && !r.allFiles[i].Deleted {
			r.allFiles[i].Name = ""
			r.allFiles[i].MimeType = ""
			r.allFiles[i].SizeBytes = 0
			r.allFiles[i].SHA256 = ""
			r.allFiles[i].UpdatedAtMillis = now
			r.allFiles[i].Deleted = true
			changed = true
			break
		}
	}
	_ = os.Remove(r.fileBlobPath(id))
	var err error
	if changed {
		err = r.persistVaultLocked()
	}
	r.mu.Unlock()
	if changed && err == nil {
		r.notifyMutation()
	}
	return err
}

func (r *LocalRepository) SnapshotForSync() VaultPayload {
	r.mu.Lock()
	defer r.mu.Unlock()
	recs := make([]PasswordRecord, len(r.allRecords))
	copy(recs, r.allRecords)
	files := make([]VaultFileRecord, len(r.allFiles))
	copy(files, r.allFiles)
	return VaultPayload{SchemaVersion: 2, Records: recs, Files: files}
}

// ComputeStateHash must match Android's LocalEncryptedRepository.computeStateHashLocked() identically.
func (r *LocalRepository) ComputeStateHash() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	recs := make([]PasswordRecord, len(r.allRecords))
	copy(recs, r.allRecords)
	sort.Slice(recs, func(i, j int) bool { return recs[i].ID < recs[j].ID })

	files := make([]VaultFileRecord, len(r.allFiles))
	copy(files, r.allFiles)
	sort.Slice(files, func(i, j int) bool { return files[i].ID < files[j].ID })

	var sb strings.Builder
	for _, rec := range recs {
		del := "0"
		if rec.Deleted {
			del = "1"
		}
		sb.WriteString(fmt.Sprintf("P:%s:%d:%s\n", rec.ID, rec.UpdatedAtMillis, del))
	}
	for _, f := range files {
		del := "0"
		if f.Deleted {
			del = "1"
		}
		sb.WriteString(fmt.Sprintf("F:%s:%d:%s:%s\n", f.ID, f.UpdatedAtMillis, del, f.SHA256))
	}
	return SHA256Hex([]byte(sb.String()))[:24]
}

func (r *LocalRepository) MergeFromPeer(
	incomingRecords []PasswordRecord,
	incomingFiles []VaultFileRecord,
	incomingBlobs map[string][]byte,
) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	changed := false
	recMap := make(map[string]PasswordRecord, len(r.allRecords))
	for _, rec := range r.allRecords {
		recMap[rec.ID] = rec
	}
	for _, remote := range incomingRecords {
		local, exists := recMap[remote.ID]
		apply := !exists ||
			remote.UpdatedAtMillis > local.UpdatedAtMillis ||
			(remote.UpdatedAtMillis == local.UpdatedAtMillis && remote.Deleted && !local.Deleted)
		if apply {
			recMap[remote.ID] = remote
			changed = true
		}
	}

	fileMap := make(map[string]VaultFileRecord, len(r.allFiles))
	for _, f := range r.allFiles {
		fileMap[f.ID] = f
	}
	for _, remote := range incomingFiles {
		local, exists := fileMap[remote.ID]
		apply := !exists ||
			remote.UpdatedAtMillis > local.UpdatedAtMillis ||
			(remote.UpdatedAtMillis == local.UpdatedAtMillis && remote.Deleted && !local.Deleted)
		if !apply {
			continue
		}
		if remote.Deleted {
			_ = os.Remove(r.fileBlobPath(remote.ID))
			fileMap[remote.ID] = remote
			changed = true
			continue
		}
		if plainBlob, ok := incomingBlobs[remote.ID]; ok && len(plainBlob) <= maxVaultFileBytes {
			enc, err := EncryptLocalVault(r.masterKey, plainBlob)
			if err == nil && r.writeAtomic(r.fileBlobPath(remote.ID), enc) == nil {
				fileMap[remote.ID] = remote
				changed = true
			}
		} else if exists && !local.Deleted && local.SHA256 == remote.SHA256 {
			if _, err := os.Stat(r.fileBlobPath(remote.ID)); err == nil {
				fileMap[remote.ID] = remote
				changed = true
			}
		}
	}

	if changed {
		newRecs := make([]PasswordRecord, 0, len(recMap))
		for _, v := range recMap {
			newRecs = append(newRecs, v)
		}
		newFiles := make([]VaultFileRecord, 0, len(fileMap))
		for _, v := range fileMap {
			newFiles = append(newFiles, v)
		}
		r.allRecords = newRecs
		r.allFiles = newFiles
		if err := r.persistVaultLocked(); err != nil {
			return true, err
		}
	}
	return changed, nil
}
