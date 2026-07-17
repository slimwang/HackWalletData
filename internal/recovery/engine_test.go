package recovery

import (
	"errors"
	"testing"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

func TestRunMatchesCandidateAndReportsPartialFailure(t *testing.T) {
	records := []wallet.VaultRecord{{ID: "one"}, {ID: "two"}}
	outcome := Run(records, []string{"bad", "correct"}, func(record wallet.VaultRecord, password string) ([]string, error) {
		if record.ID == "two" {
			return nil, errors.New("malformed vault")
		}
		if password != "correct" {
			return nil, ErrCandidateRejected
		}
		return []string{"mnemonic"}, nil
	})
	if len(outcome.Matches) != 1 || outcome.Matches[0].Password != "correct" {
		t.Fatalf("unexpected matches: %#v", outcome.Matches)
	}
	if len(outcome.Failures) != 1 || outcome.Failures[0].Record.ID != "two" {
		t.Fatalf("unexpected failures: %#v", outcome.Failures)
	}
}

func TestRunReturnsNoMatch(t *testing.T) {
	outcome := Run([]wallet.VaultRecord{{ID: "one"}}, []string{"bad"}, func(wallet.VaultRecord, string) ([]string, error) {
		return nil, ErrCandidateRejected
	})
	if len(outcome.Matches) != 0 || len(outcome.Failures) != 1 || !errors.Is(outcome.Failures[0].Err, ErrNoCandidateMatched) {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
}
