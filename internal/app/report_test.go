package app

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReport(t *testing.T) {
	result := func(walletName string, outcome Outcome, vaults int) Result {
		return Result{Browser: "chrome", Profile: "Default", Wallet: walletName, Outcome: outcome, Vaults: vaults}
	}
	partial := result("trust", OutcomePartial, 1)
	partial.Skipped = []error{errors.New(`StoredKey "x" is not valid JSON`), errors.New(`StoredKey "y" is not valid JSON`)}
	var buffer bytes.Buffer
	require.NoError(t, Report(&buffer, Summary{Results: []Result{
		{Browser: "chrome", Outcome: OutcomeError, Err: errors.New("permission denied")},
		result("metamask", OutcomeOK, 1),
		partial,
		result("phantom", OutcomeAbsent, 0),
	}}))
	assert.Equal(t, ""+
		"Browser  Profile  Wallet    Result   Vaults  Detail\n"+
		"chrome   -        -         error    0       permission denied\n"+
		"chrome   Default  metamask  ok       1       \n"+
		"chrome   Default  trust     partial  1       2 record(s) skipped: StoredKey \"x\" is not valid JSON\n"+
		"chrome   Default  phantom   absent   0       \n", buffer.String())
}

func TestOutcomeStringNamesTheUnsetZeroValue(t *testing.T) {
	assert.Equal(t, "unset", Outcome(0).String())
}
