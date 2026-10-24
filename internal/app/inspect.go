package app

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/slimwang/HackWalletData/internal/bundle"
	"github.com/slimwang/HackWalletData/internal/types"
	"github.com/slimwang/HackWalletData/internal/wallet"
)

type inspectedVault struct {
	ID      string `json:"id"`
	Wallet  string `json:"wallet"`
	Browser string `json:"browser"`
	Profile string `json:"profile"`
	Format  string `json:"format"`
	Details any    `json:"details,omitempty"`
	Error   string `json:"error,omitempty"`
}

type inspectionOutput struct {
	SchemaVersion int              `json:"schema_version"`
	ToolVersion   string           `json:"tool_version"`
	Vaults        []inspectedVault `json:"vaults"`
	Warnings      []types.Warning  `json:"warnings,omitempty"`
}

func runInspect(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("inspect", stderr, func() {
		fmt.Fprintln(stderr, "Usage: HackWalletData inspect <Vaults.hwd>")
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}
	loaded, err := bundle.Read(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	output := inspectionOutput{SchemaVersion: loaded.SchemaVersion, ToolVersion: loaded.ToolVersion, Warnings: loaded.Warnings}
	successes := 0
	for _, record := range loaded.Vaults {
		item := inspectedVault{ID: record.ID, Wallet: record.Wallet, Browser: record.Browser, Profile: record.Profile, Format: record.Format}
		details, err := inspectVault(record)
		if err != nil {
			item.Error = err.Error()
		} else {
			item.Details = details
			successes++
		}
		output.Vaults = append(output.Vaults, item)
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(data))
	if successes == 0 {
		return 1
	}
	if successes != len(loaded.Vaults) {
		return 3
	}
	return 0
}

func inspectVault(record types.VaultRecord) (any, error) {
	supported, ok := wallet.Lookup(record.Wallet)
	if !ok {
		return nil, errors.New("wallet parser is not available")
	}
	return supported.Inspect(record.RawVault)
}
