package app

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/vault"
)

func TestExtractionOutcome(t *testing.T) {
	noVault := fmt.Errorf("%w: no seed record", vault.ErrNotFound)
	skippedSeed := errors.New(`seed "x": unsupported`)
	for _, testCase := range []struct {
		name    string
		vaults  int
		skipped []error
		err     error
		want    Outcome
		wantErr error
	}{
		{"vault", 1, nil, nil, OutcomeOK, nil},
		{"vault beside a skipped entry", 1, []error{skippedSeed}, nil, OutcomePartial, nil},
		{"skipped entries alone", 0, []error{skippedSeed}, nil, OutcomeError, skippedSeed},
		{"no vault", 0, nil, noVault, OutcomeAbsent, noVault},
		{"no vault after skipped entries", 0, []error{skippedSeed}, noVault, OutcomeError, noVault},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got, gotErr := extractionOutcome(testCase.vaults, testCase.skipped, testCase.err)
			assert.Equal(t, testCase.want, got)
			assert.Equal(t, testCase.wantErr, gotErr)
		})
	}
}

// The bundle keeps an error's text, never a code for it; skipped entries keep theirs beside the outcome.
func TestSummaryRows(t *testing.T) {
	summary := ArchiveSummary{
		DirFailures: []DirFailure{{Browser: "chrome", Err: errors.New("permission denied")}},
		Results: []Result{{
			Browser: "chrome", Profile: "Default", Wallet: "trust",
			Outcome: OutcomePartial, Vaults: 1, Skipped: []error{errors.New(`StoredKey "x" is not valid JSON`)},
		}},
	}

	assert.Equal(t, []bundle.SummaryRow{
		{Browser: "chrome", Outcome: "error", Detail: "permission denied"},
		{Browser: "chrome", Profile: "Default", Wallet: "trust", Outcome: "partial", Vaults: 1, Skipped: []string{`StoredKey "x" is not valid JSON`}},
	}, summary.Rows())
}
