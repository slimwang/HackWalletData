// Package wallet is the registry of browser-extension wallets this build supports.
//
// Wallet packages parse third-party extension data with encoding/json, whose lenient v1 semantics (case-insensitive
// member names, byte slices as JSON arrays) match what extensions write. The bundle is this tool's own format and
// is read strictly with encoding/json/v2. The two meet at jsontext.Value, the raw vault.
package wallet

import (
	"encoding/json/jsontext"
	"slices"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet/binance"
	"github.com/slimwang/hackwalletdata/internal/wallet/coinbase"
	"github.com/slimwang/hackwalletdata/internal/wallet/metamask"
	"github.com/slimwang/hackwalletdata/internal/wallet/okx"
	"github.com/slimwang/hackwalletdata/internal/wallet/phantom"
	"github.com/slimwang/hackwalletdata/internal/wallet/trust"
)

// Wallet is one supported browser-extension wallet: what it is called, where its extension keeps the vault, and
// how that vault is read and parsed. Each wallet package provides these without referring to any other wallet.
type Wallet struct {
	Name        string              // the -w value and every bundle record's wallet
	ExtensionID string              // the Chrome Web Store extension ID
	Storage     browser.StorageKind // the storage backend the extension keeps its vault in
	Format      string              // the format every bundle record of this wallet carries

	// BindsToDevice is set when a vault's key can include facts about the machine its extension ran on.
	BindsToDevice bool

	// Extract reads the raw vaults from a copy of the extension's storage. Entries it found but could not read
	// come back in skipped, beside the vaults it could; storage that holds no vault is vault.ErrNotFound.
	Extract func(db *leveldb.DB) (vaults []jsontext.Value, skipped []error, err error)

	// Parse decodes a raw vault without a password.
	Parse func(raw jsontext.Value) (vault.Encrypted, error)
}

// registry is ordered by name so command output is stable.
var registry = []Wallet{
	{
		Name: binance.Name, ExtensionID: binance.ExtensionID, Storage: binance.Storage, Format: binance.Format,
		Extract: binance.Extract, Parse: binance.Parse,
	},
	{
		Name: coinbase.Name, ExtensionID: coinbase.ExtensionID, Storage: coinbase.Storage, Format: coinbase.Format,
		Extract: coinbase.Extract, Parse: coinbase.Parse,
	},
	{
		Name: metamask.Name, ExtensionID: metamask.ExtensionID, Storage: metamask.Storage, Format: metamask.Format,
		Extract: metamask.Extract, Parse: metamask.Parse,
	},
	{
		Name: okx.Name, ExtensionID: okx.ExtensionID, Storage: okx.Storage, Format: okx.Format,
		Extract: okx.Extract, Parse: okx.Parse, BindsToDevice: true,
	},
	{
		Name: phantom.Name, ExtensionID: phantom.ExtensionID, Storage: phantom.Storage, Format: phantom.Format,
		Extract: phantom.Extract, Parse: phantom.Parse,
	},
	{
		Name: trust.Name, ExtensionID: trust.ExtensionID, Storage: trust.Storage, Format: trust.Format,
		Extract: trust.Extract, Parse: trust.Parse,
	},
}

// All returns every supported wallet.
func All() []Wallet {
	return slices.Clone(registry)
}

// Lookup finds a wallet by name.
func Lookup(name string) (Wallet, bool) {
	for _, registered := range registry {
		if registered.Name == name {
			return registered, true
		}
	}
	return Wallet{}, false
}

// Names returns every wallet name, in registry order.
func Names() []string {
	names := make([]string, len(registry))
	for i, w := range registry {
		names[i] = w.Name
	}
	return names
}
