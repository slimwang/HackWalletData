package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/slimwang/hackwalletdata/internal/bundle"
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
