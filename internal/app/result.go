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

// Result is how one extraction ended, named the way the bundle records it: browser, profile, and wallet names.
type Result struct {
	Browser string
	Profile string
	Wallet  string
	Outcome Outcome
	Vaults  int     // vaults extracted
	Skipped []error // entries the wallet found but could not read
	Err     error   // why the extraction failed, or why storage that is present held no vault
}

func newResult(dir browser.UserDataDir, extraction Extraction, outcome Outcome, err error) Result {
	return Result{
		Browser: dir.Browser.Name, Profile: extraction.Profile.Name, Wallet: extraction.Wallet.Name, Outcome: outcome, Err: err,
	}
}

// DirFailure is a browser whose user data dir could not be read at all.
type DirFailure struct {
	Browser string
	Err     error
}

// ArchiveSummary is every outcome of an archive run: each dir that could not be read, then each dir's results, what
// was never extracted before what was.
type ArchiveSummary struct {
	DirFailures []DirFailure
	Results     []Result
}

// Vaults counts the vaults extracted, which a written bundle holds.
func (s ArchiveSummary) Vaults() int {
	count := 0
	for _, result := range s.Results {
		count += result.Vaults
	}
	return count
}

// Failures counts the outcomes that make a written bundle partial; absence is never one.
func (s ArchiveSummary) Failures() int {
	count := len(s.DirFailures)
	for _, result := range s.Results {
		if result.Outcome == OutcomeError || result.Outcome == OutcomePartial {
			count++
		}
	}
	return count
}

// Rows is the summary as the bundle keeps it and archive prints it: the one place its errors become text.
func (s ArchiveSummary) Rows() []bundle.SummaryRow {
	rows := make([]bundle.SummaryRow, 0, len(s.DirFailures)+len(s.Results))
	for _, failure := range s.DirFailures {
		rows = append(rows, bundle.SummaryRow{Browser: failure.Browser, Outcome: OutcomeError.String(), Detail: failure.Err.Error()})
	}
	for _, result := range s.Results {
		row := bundle.SummaryRow{
			Browser: result.Browser, Profile: result.Profile, Wallet: result.Wallet, Outcome: result.Outcome.String(), Vaults: result.Vaults,
		}
		if result.Err != nil {
			row.Detail = result.Err.Error()
		}
		for _, err := range result.Skipped {
			row.Skipped = append(row.Skipped, err.Error())
		}
		rows = append(rows, row)
	}
	return rows
}
