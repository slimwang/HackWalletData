package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

func TestWriteReadAndRejectOverwrite(t *testing.T) {
	record, err := wallet.NewVaultRecord("test-wallet", "chrome", "Default", "test-format", []byte(`{
  "data": "abc",
  "unknown": {"kept": true}
}`))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "Vaults.hwd")
	value := New("test", []wallet.VaultRecord{record}, nil)
	if err := Write(path, value); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected permissions: %o", info.Mode().Perm())
	}
	loaded, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Vaults) != 1 || loaded.Vaults[0].RawSHA256 != record.RawSHA256 {
		t.Fatalf("unexpected loaded bundle: %#v", loaded)
	}
	if err := Write(path, value); err == nil {
		t.Fatal("expected overwrite to be rejected")
	}
}

func TestReadRejectsTamperedRawVault(t *testing.T) {
	record, err := wallet.NewVaultRecord("test-wallet", "chrome", "Default", "test-format", []byte(`{"data":"abc"}`))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "Vaults.hwd")
	if err := Write(path, New("test", []wallet.VaultRecord{record}, nil)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"abc"`, `"abd"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected hash mismatch, got %v", err)
	}
}
