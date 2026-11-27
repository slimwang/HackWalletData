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

type Wallet struct {
	Name        string
	ExtensionID string
	Storage     browser.StorageKind
	Format      string

	BindsToDevice bool

	Extract func(db *leveldb.DB) (vaults []jsontext.Value, skipped []error, err error)

	Parse func(raw jsontext.Value) (vault.Encrypted, error)
}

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

func All() []Wallet {
	return slices.Clone(registry)
}

func Lookup(name string) (Wallet, bool) {
	for _, registered := range registry {
		if registered.Name == name {
			return registered, true
		}
	}
	return Wallet{}, false
}

func Names() []string {
	names := make([]string, len(registry))
	for i, w := range registry {
		names[i] = w.Name
	}
	return names
}
