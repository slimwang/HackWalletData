package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
)

// Outcome is how one extraction ended. It starts at 1, so a result whose outcome was never set does not read as ok.
type Outcome int

const (
	OutcomeOK Outcome = iota + 1
	OutcomePartial
	OutcomeAbsent
	OutcomeUnsupported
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
	case OutcomeUnsupported:
		return "unsupported"
	case OutcomeError:
		return "error"
	default:
		return "unset"
	}
}

// Result is one extraction's outcome, or a failure of a whole user data dir when Profile and Wallet are empty.
type Result struct {
	Extraction
	Outcome Outcome
	Count   int     // vaults extracted
	Skipped []error // records the extractor found but could not read
	Err     error   // why the extraction failed, or why storage that is present held no vault
}

// Summary is every result of a run, in output order: what never ran first, then each user data dir's extractions.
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

// rows is the summary as the bundle keeps it: the one place its errors become text.
func (s Summary) rows() []bundle.Row {
	rows := make([]bundle.Row, len(s.Results))
	for i, result := range s.Results {
		rows[i] = bundle.Row{
			Browser: string(result.UserDataDirID),
			Profile: result.Profile,
			Wallet:  result.Wallet,
			Outcome: result.Outcome.String(),
			Vaults:  result.Count,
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

func dirFailure(id browser.UserDataDirID, err error) Result {
	return Result{UserDataDirID: id, Outcome: OutcomeError, Err: err}
}
