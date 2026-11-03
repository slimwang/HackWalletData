// Package coinbase reads Coinbase Wallet's vault: per-account secrets in its IndexedDB "secrets-id" record.
package coinbase

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "coinbase"
	ExtensionID = "hnfanknocfeofbddgcijnmhnfnkdnaad"
	Format      = "coinbase-indexeddb-secrets-v1"
)

// Wallet is Coinbase Wallet in the wallet registry.
type Wallet struct{}

func (Wallet) Name() string               { return Name }
func (Wallet) ExtensionID() string        { return ExtensionID }
func (Wallet) Storage() vault.StorageKind { return vault.IndexedDB }
func (Wallet) Format() string             { return Format }

// Extract records the secrets-id record as stored, key and value both, since its keys sort by IndexedDB rules.
// A secrets record the parser rejects is a format change and an error, never a missing vault.
func (Wallet) Extract(db *leveldb.DB) ([]json.RawMessage, []error, error) {
	iter := db.NewIterator(nil, nil)
	defer iter.Release()
	var (
		vaults   []json.RawMessage
		parseErr error
	)
	for iter.Next() {
		if !isSecretsRecordKey(iter.Key()) || !bytes.Contains(iter.Value(), valuePropertyMarker) {
			continue
		}
		raw, err := json.Marshal(envelope{
			RecordKeyBase64:   base64.StdEncoding.EncodeToString(iter.Key()),
			RecordValueBase64: base64.StdEncoding.EncodeToString(iter.Value()),
		})
		if err != nil {
			return nil, nil, err
		}
		if _, err := parse(raw); err != nil {
			parseErr = err
			continue
		}
		vaults = append(vaults, raw)
	}
	if err := iter.Error(); err != nil {
		return nil, nil, fmt.Errorf("read IndexedDB: %w", err)
	}
	switch {
	case len(vaults) > 0:
		return vaults, nil, nil
	case parseErr != nil:
		return nil, nil, parseErr
	default:
		return nil, nil, fmt.Errorf("%w: no secrets-id record", vault.ErrNone)
	}
}

func (Wallet) Parse(raw json.RawMessage) (vault.Encrypted, error) {
	return parse(raw)
}
