package app

import (
	"errors"
	"fmt"
	"time"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

type InspectedVault struct {
	ID      string `json:"id"`
	Wallet  string `json:"wallet"`
	Browser string `json:"browser"`
	Profile string `json:"profile"`
	Format  string `json:"format"`
	*vault.Description
	Error string `json:"error,omitempty"`
}

type InspectReport struct {
	SchemaVersion int                 `json:"schema_version"`
	ToolVersion   string              `json:"tool_version"`
	Vaults        []InspectedVault    `json:"vaults"`
	Summary       []bundle.SummaryRow `json:"summary,omitempty"`
}

func (r InspectReport) Unparsed() int {
	count := 0
	for _, inspected := range r.Vaults {
		if inspected.Error != "" {
			count++
		}
	}
	return count
}

func Inspect(bundlePath string) (InspectReport, error) {
	loaded, err := readBundle(bundlePath)
	if err != nil {
		return InspectReport{}, err
	}
	report := InspectReport{
		SchemaVersion: loaded.SchemaVersion,
		ToolVersion:   loaded.ToolVersion,
		Summary:       loaded.Summary,
	}
	for _, record := range loaded.Vaults {
		inspected := InspectedVault{
			ID: record.ID, Wallet: record.Wallet, Browser: record.Browser,
			Profile: record.Profile, Format: record.Format,
		}
		sealed, err := parseVault(record)
		if err != nil {
			inspected.Error = err.Error()
		} else {
			description := sealed.Describe()
			inspected.Description = &description
		}
		report.Vaults = append(report.Vaults, inspected)
	}
	if report.Unparsed() == len(report.Vaults) {
		return report, errors.New("no vault record could be parsed")
	}
	return report, nil
}

func readBundle(bundlePath string) (bundle.Bundle, error) {
	loaded, err := bundle.Read(bundlePath)
	if err != nil {
		return bundle.Bundle{}, err
	}
	log.Debugf("%s: schema %d, %d vault(s), written by %s at %s", bundlePath, loaded.SchemaVersion, len(loaded.Vaults),
		loaded.ToolVersion, loaded.CreatedAt.Format(time.RFC3339))
	return loaded, nil
}

func parseVault(record bundle.Record) (vault.Encrypted, error) {
	recordWallet, ok := wallet.Lookup(record.Wallet)
	if !ok {
		return nil, fmt.Errorf("wallet %q is not supported by this build", record.Wallet)
	}
	return recordWallet.Parse(record.RawVault)
}
