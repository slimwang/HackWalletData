package recovery

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

var ErrNoCandidateMatched = errors.New("no candidate matched")

type answer struct {
	mnemonics []string
	err       error
}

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
				default:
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
