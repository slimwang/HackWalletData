package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// Outcome is how one extraction ended. It starts at 1, so a result whose outcome was never set does not read as ok.
type Outcome int

const (
	OutcomeOK Outcome = iota + 1
	OutcomePartial
	OutcomeAbsent
	OutcomeError
)

func (o Outcome) String() string {
	switch o {
	case OutcomeOK:
		return "ok"
	case OutcomePartial:
		return "partial"
	case OutcomeAbsent:
		return "absent"
	case OutcomeError:
		return "error"
	default:
		return "unset"
	}
}

// Result is how one wallet's extraction from one profile ended, or why a whole browser's data could not be read
// when Profile and Wallet are empty.
type Result struct {
	Browser string
	Profile string
	Wallet  string
	Outcome Outcome
	Vaults  int     // vaults extracted
	Skipped []error // records the extractor found but could not read
	Err     error   // why the extraction failed, or why storage that is present held no vault
}

func newResult(dir browser.UserDataDir, profile browser.Profile, w wallet.Wallet, outcome Outcome, err error) Result {
	return Result{Browser: dir.Browser.Name, Profile: profile.Name, Wallet: w.Name, Outcome: outcome, Err: err}
}

// Summary is every result of a run, in output order: what was never extracted first, then each user data dir's
// extractions.
type Summary struct {
	Results []Result
}

// failures counts the results that make a written bundle partial; absence is never one.
func (s Summary) failures() int {
	count := 0
	for _, result := range s.Results {
		if result.Outcome == OutcomeError || result.Outcome == OutcomePartial {
			count++
		}
	}
	return count
}

// Rows is the summary as the bundle keeps it and archive prints it: the one place its errors become text.
func (s Summary) Rows() []bundle.SummaryRow {
	rows := make([]bundle.SummaryRow, len(s.Results))
	for i, result := range s.Results {
		rows[i] = bundle.SummaryRow{
			Browser: result.Browser,
			Profile: result.Profile,
			Wallet:  result.Wallet,
			Outcome: result.Outcome.String(),
			Vaults:  result.Vaults,
		}
		if result.Err != nil {
			rows[i].Detail = result.Err.Error()
		}
		for _, err := range result.Skipped {
			rows[i].Skipped = append(rows[i].Skipped, err.Error())
		}
	}
	return rows
}
