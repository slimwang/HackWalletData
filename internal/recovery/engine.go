// Package recovery tries password candidates against parsed vaults.
package recovery

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// ErrNoCandidateMatched reports a vault every candidate was tried against without unlocking it.
var ErrNoCandidateMatched = errors.New("no candidate matched")

// Target is one vault to recover: its bundle record and the parsed vault each candidate is tried against.
type Target struct {
	Record vault.Record
	Vault  vault.Encrypted
}

// Match is a recovered vault. Password stays in memory only; no output ever records it.
type Match struct {
	Record    vault.Record
	Password  string
	Mnemonics []string
}

// Failure is a vault that was not recovered, and why.
type Failure struct {
	Record vault.Record
	Err    error
}

// Run tries the candidates against each target in turn and returns the vaults it recovered and the ones it did not.
// workers caps the parallel attempts per vault; 0 or less uses GOMAXPROCS. Its error means ctx stopped the run
// before every target was tried.
func Run(ctx context.Context, targets []Target, candidates []string, workers int) ([]Match, []Failure, error) {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	var (
		matches  []Match
		failures []Failure
	)
	for _, target := range targets {
		match, err := unlock(ctx, target, candidates, workers)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return matches, failures, fmt.Errorf("recovery stopped: %w", ctxErr)
		}
		if err != nil {
			failures = append(failures, Failure{Record: target.Record, Err: err})
			continue
		}
		matches = append(matches, match)
	}
	return matches, failures, nil
}

type answer struct {
	password  string
	mnemonics []string
	err       error
}

// unlock stops every worker at the first answer: a password that unlocks the vault, or an error no other
// password would change. It returns only once every worker has.
func unlock(ctx context.Context, target Target, candidates []string, workers int) (Match, error) {
	if len(candidates) == 0 {
		return Match{}, ErrNoCandidateMatched
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan string)
	answers := make(chan answer, 1)

	var wg sync.WaitGroup
	for range min(workers, len(candidates)) {
		wg.Go(func() {
			for candidate := range jobs {
				mnemonics, err := target.Vault.Unlock(candidate)
				if errors.Is(err, vault.ErrCandidateRejected) {
					continue
				}
				select {
				case answers <- answer{password: candidate, mnemonics: mnemonics, err: err}:
					cancel()
				default: // another worker answered first
				}
				return
			}
		})
	}
	wg.Go(func() {
		defer close(jobs)
		for _, candidate := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- candidate:
			}
		}
	})
	wg.Wait()
	close(answers)

	found, ok := <-answers
	switch {
	case !ok:
		return Match{}, ErrNoCandidateMatched
	case found.err != nil:
		return Match{}, found.err
	default:
		return Match{Record: target.Record, Password: found.password, Mnemonics: found.mnemonics}, nil
	}
}
