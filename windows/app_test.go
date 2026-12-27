package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPasswordGenerator(t *testing.T) {
	cfg := PasswordConfig{
		Length:           20,
		IncludeUppercase: true,
		IncludeLowercase: true,
		IncludeDigits:    true,
		IncludeSymbols:   true,
		ExcludeAmbiguous: true,
	}
	pwd, strength, err := GeneratePassword(cfg)
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	if len(pwd) != 20 {
		t.Fatalf("expected length 20, got %d", len(pwd))
	}
	if strength.EntropyBits < 100 {
		t.Fatalf("expected high entropy, got %f", strength.EntropyBits)
	}
	for _, ch := range "0Oo1lI" {
		if bytes.ContainsRune([]byte(pwd), ch) {
			t.Fatalf("ambiguous char %q found in %s", ch, pwd)
		}
	}
}

func TestLanIPGuard(t *testing.T) {
	for _, allowed := range []string{"192.168.1.10", "10.0.0.5", "172.16.0.1", "127.0.0.1"} {
		if !IsPrivateLanIP(net.ParseIP(allowed)) {
			t.Fatalf("expected %s to be allowed", allowed)
		}
	}
	for _, blocked := range []string{"8.8.8.8", "1.1.1.1", "142.250.190.78"} {
		if IsPrivateLanIP(net.ParseIP(blocked)) {
			t.Fatalf("expected %s to be blocked", blocked)
		}
	}
}

func TestVaultAndP2pSyncBidirectional(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	dirWrong := t.TempDir()

	keyA, _ := LoadOrCreateMasterKey(dirA)
	keyB, _ := LoadOrCreateMasterKey(dirB)
	keyW, _ := LoadOrCreateMasterKey(dirWrong)

	repoA, err := NewLocalRepository(dirA, keyA)
	if err != nil {
		t.Fatal(err)
	}
	repoB, err := NewLocalRepository(dirB, keyB)
	if err != nil {
		t.Fatal(err)
	}
	repoW, err := NewLocalRepository(dirWrong, keyW)
	if err != nil {
		t.Fatal(err)
	}

	secretBytes := []byte("PRIVATE-SSH-KEY-CONTENT-2026")
	fileA, err := repoA.ImportFile("id_ed25519.key", "text/plain", secretBytes)
	if err != nil {
		t.Fatal(err)
	}
	rawDisk, _ := os.ReadFile(filepath.Join(dirA, "vault_files", fileA.ID+".enc"))
	if bytes.Contains(rawDisk, secretBytes) {
		t.Fatal("plaintext file bytes leaked on disk")
	}

	_ = repoA.SaveRecord(PasswordRecord{
		ID: "rec-a", Password: "Win#Password123!", Label: "GitHub",
		CreatedAtMillis: 1000, UpdatedAtMillis: 1000, Length: 16, EntropyBits: 96, CharsetSummary: "大写·小写·数字·符号",
	})
	_ = repoB.SaveRecord(PasswordRecord{
		ID: "rec-b", Password: "And#Password456!", Label: "Email",
		CreatedAtMillis: 2000, UpdatedAtMillis: 2000, Length: 16, EntropyBits: 96, CharsetSummary: "大写·小写·数字·符号",
	})

	engA := NewP2pSyncEngine(repoA, "windows", 0, 0)
	engB := NewP2pSyncEngine(repoB, "android", 0, 0)
	engW := NewP2pSyncEngine(repoW, "windows", 0, 0)
	defer engA.Stop()
	defer engB.Stop()
	defer engW.Stop()

	engA.Reconfigure(true, "SHARED-LAN-KEY-2026", "win-1", "MyPC")
	engB.Reconfigure(true, "SHARED-LAN-KEY-2026", "and-1", "MyPhone")
	engW.Reconfigure(true, "WRONG-KEY", "bad-1", "Intruder")

	portB := engB.Status().ListenPort
	if portB == 0 {
		t.Fatal("server port not bound")
	}

	if engW.SyncWithAddress("127.0.0.1", portB) {
		t.Fatal("wrong key peer must fail sync")
	}
	if !engA.SyncWithAddress("127.0.0.1", portB) {
		t.Fatal("valid E2E sync failed")
	}

	if len(repoA.VisibleRecords()) != 2 || len(repoB.VisibleRecords()) != 2 {
		t.Fatalf("expected 2 records on both peers, got A=%d B=%d", len(repoA.VisibleRecords()), len(repoB.VisibleRecords()))
	}
	if len(repoB.VisibleFiles()) != 1 {
		t.Fatalf("expected 1 file on peer B, got %d", len(repoB.VisibleFiles()))
	}
	gotBytes, _, err := repoB.ReadFileBytes(fileA.ID)
	if err != nil || !bytes.Equal(gotBytes, secretBytes) {
		t.Fatalf("synced file bytes mismatch: err=%v", err)
	}
	if repoA.ComputeStateHash() != repoB.ComputeStateHash() {
		t.Fatalf("state hashes diverged: %s vs %s", repoA.ComputeStateHash(), repoB.ComputeStateHash())
	}

	// Delete on A -> propagates tombstone to B
	_ = repoA.DeleteFile(fileA.ID)
	_ = repoA.DeleteRecord("rec-b")
	if !engA.SyncWithAddress("127.0.0.1", portB) {
		t.Fatal("delete propagation sync failed")
	}
	if len(repoB.VisibleFiles()) != 0 || len(repoB.VisibleRecords()) != 1 {
		t.Fatalf("tombstones did not propagate: files=%d records=%d", len(repoB.VisibleFiles()), len(repoB.VisibleRecords()))
	}
}

func TestCrossPlatformCryptoVector(t *testing.T) {
	key := DeriveSyncKey("TEST-SYNC-1234")
	gid := ComputeGroupID(key)
	const wantGID = "2dc9bb368ff3d6f0"
	if gid != wantGID {
		t.Fatalf("cross-platform groupId mismatch: got %s, want %s", gid, wantGID)
	}
}

func TestSyncEnvelopeNeverEmitsNull(t *testing.T) {
	samples := []SyncEnvelope{
		{Kind: "HELLO", DeviceID: "d1", DeviceName: "PC", Platform: "windows", OK: true},
		{Kind: "DIFF", DeviceID: "d1", DeviceName: "PC", Platform: "windows", OK: true},
		{Kind: "PUSH", OK: true},
		{Kind: "DONE", OK: true},
	}
	for _, env := range samples {
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("null")) {
			t.Fatalf("SyncEnvelope %s emitted JSON null (breaks kotlinx.serialization): %s", env.Kind, string(raw))
		}
	}
}

func TestLiveGoPeerServer(t *testing.T) {
	portStr := os.Getenv("INTEROP_PORT")
	if portStr == "" {
		t.Skip("set INTEROP_PORT to run live Kotlin-Go interop server")
	}
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	dir := t.TempDir()
	key, err := LoadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewLocalRepository(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	_, err = repo.ImportFile("from_windows.txt", "text/plain", []byte("WINDOWS-TO-ANDROID-FILE-2026"))
	if err != nil {
		t.Fatal(err)
	}
	_ = repo.SaveRecord(PasswordRecord{
		ID: "win-rec-1", Password: "Win#Pass888!", Label: "来自Windows",
		CreatedAtMillis: 6000, UpdatedAtMillis: 6000, Length: 12, EntropyBits: 75, CharsetSummary: "大写·小写·数字·符号",
	})

	eng := NewP2pSyncEngine(repo, "windows", 0, port)
	defer eng.Stop()
	eng.Reconfigure(true, "INTEROP-SECRET-2026", "win-interop", "WinTest")

	readyFile := os.Getenv("INTEROP_READY_FILE")
	if readyFile != "" {
		_ = os.WriteFile(readyFile, []byte("ready"), 0644)
	}

	// Wait up to 60s for Kotlin peer to sync and push Android password + file
	for i := 0; i < 600; i++ {
		recs := repo.VisibleRecords()
		files := repo.VisibleFiles()
		hasAndRec := false
		for _, r := range recs {
			if r.ID == "and-rec-1" && r.Password == "And#Pass999!" {
				hasAndRec = true
			}
		}
		hasAndFile := false
		for _, f := range files {
			if f.Name == "from_android.txt" {
				if data, _, err := repo.ReadFileBytes(f.ID); err == nil && string(data) == "ANDROID-TO-WINDOWS-FILE-2026" {
					hasAndFile = true
				}
			}
		}
		if hasAndRec && hasAndFile {
			return
		}
		<-time.After(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Kotlin peer to sync; records=%d files=%d", len(repo.VisibleRecords()), len(repo.VisibleFiles()))
}
