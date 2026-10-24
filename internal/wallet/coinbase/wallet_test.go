package coinbase

import (
	"errors"
	"testing"

	"github.com/slimwang/HackWalletData/internal/types"
)

func TestWalletRecoverReturnsMnemonics(t *testing.T) {
	const password = "correct password"
	raw := makeTestEnvelope(t, password, map[string]string{"mnemonic/ETH/0x1234": testMnemonic})

	mnemonics, err := Wallet{}.Recover(raw, password)
	if err != nil {
		t.Fatal(err)
	}
	if len(mnemonics) == 0 {
		t.Fatal("Recover returned no mnemonics")
	}
	for _, mnemonic := range mnemonics {
		if mnemonic != testMnemonic {
			t.Errorf("recovered %q, want %q", mnemonic, testMnemonic)
		}
	}
}

// A wrong password must surface as the shared sentinel, otherwise the recovery
// engine treats a rejected candidate as a hard failure and stops trying.
func TestWalletRecoverMapsWrongPasswordToCandidateRejected(t *testing.T) {
	const password = "correct password"
	raw := makeTestEnvelope(t, password, map[string]string{"mnemonic/ETH/0x1234": testMnemonic})

	_, err := Wallet{}.Recover(raw, "wrong password")
	if !errors.Is(err, types.ErrCandidateRejected) {
		t.Fatalf("Recover returned %v, want types.ErrCandidateRejected", err)
	}
}

func TestWalletInspectNeedsNoPassword(t *testing.T) {
	const password = "correct password"
	raw := makeTestEnvelope(t, password, map[string]string{"mnemonic/ETH/0x1234": testMnemonic})

	details, err := Wallet{}.Inspect(raw)
	if err != nil {
		t.Fatal(err)
	}
	if details == nil {
		t.Fatal("Inspect returned no details")
	}
}

func TestWalletIdentity(t *testing.T) {
	if got := (Wallet{}).Name(); got != Name {
		t.Errorf("Name() = %q, want %q", got, Name)
	}
	if got := (Wallet{}).ExtensionID(); got != ExtensionID {
		t.Errorf("ExtensionID() = %q, want %q", got, ExtensionID)
	}
	if (Wallet{}).Storage() == "" {
		t.Error("Storage() is empty")
	}
}
