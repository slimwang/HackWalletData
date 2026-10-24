package trust

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const (
	fixturePassword = "TrustWalletP@ssW0rd"
	fixtureMnemonic = "lizard cigar ski okay survey fame ticket camera raven answer tragic legend"
)

func loadFixture(t *testing.T, name string) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "trust", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A profile where a wallet was deleted and re-imported: trust:vaultId advanced
// but the live wallet list stayed under the previous id, so the decrypted Vault
// names a record that was never written. Captured from a real Trust Wallet
// profile; see testdata/README.md.
func TestRecoverDeletedAndReimportedProfile(t *testing.T) {
	parsed, err := Parse(loadFixture(t, "deleted-and-reimported.json"))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PasswordIterations != 210000 {
		t.Errorf("PasswordIterations = %d, want the recorded 210000", parsed.PasswordIterations)
	}

	decrypted, err := Decrypt(parsed, fixturePassword)
	if err != nil {
		t.Fatalf("captured profile did not decrypt: %v", err)
	}
	mnemonics, err := Recover(decrypted)
	if err != nil {
		t.Fatal(err)
	}
	if len(mnemonics) != 1 || mnemonics[0] != fixtureMnemonic {
		t.Fatalf("recovered %d mnemonic(s), first matches = %v", len(mnemonics), len(mnemonics) == 1 && mnemonics[0] == fixtureMnemonic)
	}

	// The wallet-list fallback must not weaken password rejection.
	if _, err := Decrypt(parsed, "wrong-password"); err == nil {
		t.Error("wrong password was accepted")
	}
}
