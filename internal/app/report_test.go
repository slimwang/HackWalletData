package app

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReport(t *testing.T) {
	extraction := func(walletName string) Extraction {
		return Extraction{UserDataDirID: "chrome", Profile: "Default", Wallet: walletName}
	}
	var buffer bytes.Buffer
	require.NoError(t, Report(&buffer, Summary{Results: []Result{
		dirFailure("chrome", errors.New("permission denied")),
		{Extraction: extraction("metamask"), Outcome: OutcomeOK, Count: 1},
		{Extraction: extraction("trust"), Outcome: OutcomePartial, Count: 1, Skipped: []error{
			errors.New(`StoredKey "x" is not valid JSON`), errors.New(`StoredKey "y" is not valid JSON`),
		}},
		{Extraction: extraction("phantom"), Outcome: OutcomeAbsent},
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
	assert.Equal(t, "unsupported", OutcomeUnsupported.String())
}
