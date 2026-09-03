package app

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/pbkdf2"

	"github.com/slimwang/HackWalletData/internal/bundle"
	"github.com/slimwang/HackWalletData/internal/wallet"
	"github.com/slimwang/HackWalletData/internal/wallet/metamask"
)

const appTestMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestHelpVersionAndUsage(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantOutput string
	}{
		{name: "help", args: []string{"--help"}, wantCode: 0, wantOutput: "HackWalletData recover"},
		{name: "version", args: []string{"version"}, wantCode: 0, wantOutput: "HackWalletData dev"},
		{name: "unknown", args: []string{"unknown"}, wantCode: 2, wantOutput: "unknown command"},
		{name: "inspect missing input", args: []string{"inspect"}, wantCode: 2, wantOutput: "Usage: HackWalletData inspect"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(test.args, nil, &stdout, &stderr)
			if code != test.wantCode {
				t.Fatalf("exit code %d, want %d", code, test.wantCode)
			}
			if combined := stdout.String() + stderr.String(); !strings.Contains(combined, test.wantOutput) {
				t.Fatalf("output %q does not contain %q", combined, test.wantOutput)
			}
		})
	}
}

func TestInspectAndRecoverCommands(t *testing.T) {
	path := writeAppTestBundle(t, "correct password", 12000)

	var inspectOut, inspectErr bytes.Buffer
	if code := Run([]string{"inspect", path}, nil, &inspectOut, &inspectErr); code != 0 {
		t.Fatalf("inspect exit code %d: %s", code, inspectErr.String())
	}
	if !strings.Contains(inspectOut.String(), `"iterations": 12000`) {
		t.Fatalf("inspect output does not contain parsed parameters: %s", inspectOut.String())
	}

	var recoverOut, recoverErr bytes.Buffer
	if code := Run([]string{"recover", "--password", "correct password", path}, nil, &recoverOut, &recoverErr); code != 0 {
		t.Fatalf("recover exit code %d: %s", code, recoverErr.String())
	}
	if !strings.Contains(recoverOut.String(), appTestMnemonic) {
		t.Fatalf("recovery output does not contain expected mnemonic: %s", recoverOut.String())
	}

	var wrongOut, wrongErr bytes.Buffer
	if code := Run([]string{"recover", "--password", "wrong password", path}, nil, &wrongOut, &wrongErr); code != 1 {
		t.Fatalf("wrong-password exit code %d, want 1", code)
	}
	if strings.Contains(wrongOut.String(), appTestMnemonic) {
		t.Fatalf("wrong password produced a mnemonic: %s", wrongOut.String())
	}
}

func TestRecoverPasswordFileReportsMatchedCandidate(t *testing.T) {
	path := writeAppTestBundle(t, "second candidate", 10000)
	passwordFile := filepath.Join(t.TempDir(), "passwords.txt")
	if err := os.WriteFile(passwordFile, []byte("first candidate\nsecond candidate\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := Run([]string{"recover", "--password-file", passwordFile, path}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("recover exit code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"password": "second candidate"`) {
		t.Fatalf("matched candidate missing from output: %s", stdout.String())
	}
}

func writeAppTestBundle(t *testing.T, password string, iterations int) string {
	t.Helper()
	raw := makeAppTestVault(t, password, iterations)
	record, err := wallet.NewVaultRecord(metamask.Name, "chrome", "Default", metamask.Format, raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "Vaults.hwd")
	if err := bundle.Write(path, bundle.New("test", []wallet.VaultRecord{record}, nil)); err != nil {
		t.Fatal(err)
	}
	return path
}

func makeAppTestVault(t *testing.T, password string, iterations int) json.RawMessage {
	t.Helper()
	plaintext, err := json.Marshal([]map[string]any{{
		"type": "HD Key Tree",
		"data": map[string]any{"mnemonic": appTestMnemonic},
	}})
	if err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef0123456789abcdef")
	iv := []byte("0123456789ab")
	key := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	vault := map[string]any{
		"data": base64.StdEncoding.EncodeToString(gcm.Seal(nil, iv, plaintext, nil)),
		"iv":   base64.StdEncoding.EncodeToString(iv),
		"salt": base64.StdEncoding.EncodeToString(salt),
		"keyMetadata": map[string]any{
			"algorithm": "PBKDF2",
			"params":    map[string]any{"iterations": iterations},
		},
	}
	raw, err := json.Marshal(vault)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
