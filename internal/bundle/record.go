package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
)

// Record is one encrypted wallet vault as the bundle keeps it. ID hashes the other identity fields with the RFC 8785
// canonical form of the raw vault, so it is a stable reference and the record's integrity check at once, and no
// re-encoding of the same JSON (whitespace, escaping, member order) can break it.
type Record struct {
	ID       string         `json:"id"`
	Wallet   string         `json:"wallet"`
	Browser  string         `json:"browser"`
	Profile  string         `json:"profile"`
	Format   string         `json:"format"`
	RawVault jsontext.Value `json:"raw_vault"`
}

// NewRecord returns record with its raw vault compacted and its ID computed from its contents, ignoring any ID it
// already carries. JSON with no canonical form, as with duplicate names or invalid UTF-8, is rejected.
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

// Validate checks that r names its wallet and format and that its ID still matches its contents.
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
