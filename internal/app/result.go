package app

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
)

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

type Result struct {
	Browser string
	Profile string
	Wallet  string
	Outcome Outcome
	Vaults  int
	Skipped []error
	Err     error
}

func newResult(dir browser.UserDataDir, extraction plannedExtraction, outcome Outcome, err error) Result {
	return Result{
		Browser: dir.Browser.Name, Profile: extraction.Profile.Name, Wallet: extraction.Wallet.Name, Outcome: outcome,
		Err: relativeError(err, dir.Path),
	}
}

func relativeError(err error, userDataDirPath string) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	for _, absolutePath := range []string{userDataDirPath, os.TempDir()} {
		if absolutePath != "" {
			text = strings.ReplaceAll(text, filepath.Clean(absolutePath)+string(filepath.Separator), "")
		}
	}
	if text == err.Error() {
		return err
	}
	return &relativePathError{err: err, text: text}
}

type relativePathError struct {
	err  error
	text string
}

func (e *relativePathError) Error() string { return e.text }

func (e *relativePathError) Unwrap() error { return e.err }

type DirFailure struct {
	Browser string
	Err     error
}

type ArchiveSummary struct {
	DirFailures []DirFailure
	Results     []Result
}

func (s ArchiveSummary) Vaults() int {
	count := 0
	for _, result := range s.Results {
		count += result.Vaults
	}
	return count
}

func (s ArchiveSummary) Failures() int {
	count := len(s.DirFailures)
	for _, result := range s.Results {
		if result.Outcome == OutcomeError || result.Outcome == OutcomePartial {
			count++
		}
	}
	return count
}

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
