package app

import (
	"errors"
	"fmt"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// InspectedVault is one vault's description in the inspect report.
type InspectedVault struct {
	ID      string `json:"id"`
	Wallet  string `json:"wallet"`
	Browser string `json:"browser"`
	Profile string `json:"profile"`
	Format  string `json:"format"`
	Details any    `json:"details,omitempty"`
	Error   string `json:"error,omitempty"`
}

// InspectReport is the whole-bundle inspect output.
type InspectReport struct {
	SchemaVersion int              `json:"schema_version"`
	ToolVersion   string           `json:"tool_version"`
	Vaults        []InspectedVault `json:"vaults"`
	Summary       []bundle.Row     `json:"summary,omitempty"`
}

// JSON renders the report as indented JSON with a trailing newline.
func (r InspectReport) JSON() ([]byte, error) {
	return indentJSON(r)
}

// Inspect validates a bundle and describes every vault without a password. It
// returns the report together with a PartialError when only some records parse,
// or a plain error when none do.
func Inspect(path string) (InspectReport, error) {
	loaded, err := bundle.Read(path)
	if err != nil {
		return InspectReport{}, err
	}
	report := InspectReport{
		SchemaVersion: loaded.SchemaVersion,
		ToolVersion:   loaded.ToolVersion,
		Summary:       loaded.Summary,
	}
	parsed := 0
	for _, record := range loaded.Vaults {
		item := InspectedVault{
			ID: record.ID, Wallet: record.Wallet, Browser: record.Browser,
			Profile: record.Profile, Format: record.Format,
		}
		details, inspectErr := inspectVault(record)
		if inspectErr != nil {
			item.Error = inspectErr.Error()
		} else {
			item.Details = details
			parsed++
		}
		report.Vaults = append(report.Vaults, item)
	}
	switch {
	case parsed == 0:
		return report, errors.New("no vault record could be parsed")
	case parsed != len(loaded.Vaults):
		return report, Partialf("parsed %d of %d vault records", parsed, len(loaded.Vaults))
	default:
		return report, nil
	}
}

func inspectVault(record vault.Record) (any, error) {
	parsed, err := parseVault(record)
	if err != nil {
		return nil, err
	}
	return parsed.Inspect(), nil
}

// parseVault finds the record's wallet in this build and parses its raw vault.
func parseVault(record vault.Record) (vault.Encrypted, error) {
	supported, ok := wallet.Lookup(record.Wallet)
	if !ok {
		return nil, fmt.Errorf("wallet %q is not supported by this build", record.Wallet)
	}
	return supported.Parse(record.RawVault)
}
