package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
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
