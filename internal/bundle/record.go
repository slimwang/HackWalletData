package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
)

type Record struct {
	ID       string         `json:"id"`
	Wallet   string         `json:"wallet"`
	Browser  string         `json:"browser"`
	Profile  string         `json:"profile"`
	Format   string         `json:"format"`
	RawVault jsontext.Value `json:"raw_vault"`
}

func NewRecord(record Record) (Record, error) {
	record.RawVault = record.RawVault.Clone()
	if err := record.RawVault.Compact(); err != nil {
		return Record{}, fmt.Errorf("invalid raw vault JSON: %w", err)
	}
	id, err := record.contentID()
	if err != nil {
		return Record{}, fmt.Errorf("invalid raw vault JSON: %w", err)
	}
	record.ID = id
	return record, nil
}

func (r Record) Validate() error {
	if r.ID == "" || r.Wallet == "" || r.Format == "" {
		return errors.New("vault record is missing identity fields")
	}
	id, err := r.contentID()
	if err != nil {
		return fmt.Errorf("vault %s contains invalid raw JSON: %w", r.ID, err)
	}
	if id != r.ID {
		return fmt.Errorf("vault %s does not match its contents", r.ID)
	}
	return nil
}

func (r Record) contentID() (string, error) {
	canonical := r.RawVault.Clone()
	if err := canonical.Canonicalize(); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.Join([][]byte{
		[]byte(r.Wallet), []byte(r.Browser), []byte(r.Profile), canonical,
	}, []byte{0}))
	return "vault-" + hex.EncodeToString(sum[:8]), nil
}
