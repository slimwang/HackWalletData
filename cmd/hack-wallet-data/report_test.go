package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/slimwang/hackwalletdata/internal/app"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/recovery"
)

func TestPrintSummary(t *testing.T) {
	row := func(walletName, outcome string, vaults int) bundle.SummaryRow {
		return bundle.SummaryRow{Browser: "chrome", Profile: "Default", Wallet: walletName, Outcome: outcome, Vaults: vaults}
	}
	partial := row("trust", "partial", 1)
	partial.Skipped = []string{`StoredKey "x" is not valid JSON`, `StoredKey "y" is not valid JSON`}
	var buffer bytes.Buffer

	printSummary(&buffer, []bundle.SummaryRow{
		{Browser: "chrome", Outcome: "error", Detail: "permission denied"},
		row("metamask", "ok", 1),
		partial,
		row("phantom", "absent", 0),
	})

	assert.Equal(t, ""+
		"Browser  Profile  Wallet    Result   Vaults  Detail\n"+
		"chrome   -        -         error    0       permission denied\n"+
		"chrome   Default  metamask  ok       1       \n"+
		"chrome   Default  trust     partial  1       2 entries skipped, first: StoredKey \"x\" is not valid JSON\n"+
		"chrome   Default  phantom   absent   0       \n", buffer.String())
}

// A device-bound vault archived from a copied profile rejects the right password too, so that cause is named.
func TestPrintRestoreFailuresNamesTheDeviceCauseForADeviceBoundWallet(t *testing.T) {
	var buffer bytes.Buffer
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	printRestoreFailures(app.RestoreSummary{Vaults: []app.RestoredVault{
		{Record: bundle.Record{ID: "vault-1", Wallet: "okx"}, Err: recovery.ErrNoCandidateMatched},
		{Record: bundle.Record{ID: "vault-2", Wallet: "binance"}, Err: recovery.ErrNoCandidateMatched},
	}})

	assert.Equal(t, 1, strings.Count(buffer.String(), "machine that wrote it"), buffer.String())
	assert.Contains(t, buffer.String(), "okx can bind a vault to the machine that wrote it")
}
