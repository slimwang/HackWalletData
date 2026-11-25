// Package recovery tries password candidates against a sealed vault.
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

type answer struct {
	mnemonics []string
	err       error
}

// Unlock tries the candidates against sealed, at most workers at a time; 0 or less uses GOMAXPROCS. It stops every
// worker at the first answer: a candidate that unlocks the vault, or an error no other candidate would change. Its
// error is ErrCostOutOfBounds, before any candidate, when the vault's key derivation costs more than the bounds in
// cost.go; ErrNoCandidateMatched when every candidate was rejected; and wraps ctx's when ctx stopped the attempt.
func Unlock(ctx context.Context, sealed vault.Encrypted, candidates []string, workers int) ([]string, error) {
	if err := checkCost(sealed.Describe()); err != nil {
		return nil, err
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if len(candidates) == 0 {
		return nil, ErrNoCandidateMatched
	}
	attempt, stopAttempt := context.WithCancel(ctx)
	defer stopAttempt()
	pending := make(chan string)
	answers := make(chan answer, 1)

	var running sync.WaitGroup
	for range min(workers, len(candidates)) {
		running.Go(func() {
			for candidate := range pending {
				mnemonics, err := sealed.Unlock(candidate)
				if errors.Is(err, vault.ErrCandidateRejected) {
					continue
				}
				select {
				case answers <- answer{mnemonics: mnemonics, err: err}:
					stopAttempt()
				default: // another worker answered first
				}
				return
			}
		})
	}
	running.Go(func() {
		defer close(pending)
		for _, candidate := range candidates {
			select {
			case <-attempt.Done():
				return
			case pending <- candidate:
			}
		}
	})
	running.Wait()
	close(answers)

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("recovery stopped: %w", err)
	}
	found, ok := <-answers
	switch {
	case !ok:
		return nil, ErrNoCandidateMatched
	case found.err != nil:
		return nil, found.err
	default:
		return found.mnemonics, nil
	}
}
