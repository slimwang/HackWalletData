package binance

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/storedjson"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

const (
	Name        = "binance"
	ExtensionID = "cadiboklkpojfamcoggejbbdjcoiljjk"
	Storage     = browser.LocalExtensionSettings
	Format      = "binance-keyring-vault-v1"

	storageKey = "keyring-vault"
	hdKeyring  = "hd"
)

func Extract(db *leveldb.DB) ([]jsontext.Value, []error, error) {
	value, err := db.Get([]byte(storageKey), nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, nil, fmt.Errorf("%w: no %s entry", vault.ErrNotFound, storageKey)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", storageKey, err)
	}
	raw, err := storedjson.Unquote(value)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", storageKey, err)
	}
	if _, err := parse(raw); err != nil {
		return nil, nil, err
	}
	return []jsontext.Value{raw}, nil, nil
}

func Parse(raw jsontext.Value) (vault.Encrypted, error) {
	return parse(raw)
}
