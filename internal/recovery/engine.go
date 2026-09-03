package recovery

import (
	"context"
	"errors"
	"runtime"
	"sync"

	"github.com/slimwang/HackWalletData/internal/wallet"
)

var (
	ErrCandidateRejected  = errors.New("candidate rejected")
	ErrNoCandidateMatched = errors.New("no candidate matched")
)

type AttemptFunc func(record wallet.VaultRecord, password string) ([]string, error)

type Match struct {
	Record    wallet.VaultRecord
	Password  string
	Mnemonics []string
}

type Failure struct {
	Record wallet.VaultRecord
	Err    error
}

type Outcome struct {
	Matches  []Match
	Failures []Failure
}

func Run(records []wallet.VaultRecord, candidates []string, attempt AttemptFunc) Outcome {
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	var outcome Outcome
	for _, record := range records {
		match, err := runRecord(record, candidates, workers, attempt)
		if err != nil {
			outcome.Failures = append(outcome.Failures, Failure{Record: record, Err: err})
			continue
		}
		outcome.Matches = append(outcome.Matches, match)
	}
	return outcome
}

type attemptResult struct {
	password  string
	mnemonics []string
	err       error
}

func runRecord(record wallet.VaultRecord, candidates []string, workers int, attempt AttemptFunc) (Match, error) {
	if len(candidates) == 0 {
		return Match{}, ErrNoCandidateMatched
	}
	if workers > len(candidates) {
		workers = len(candidates)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	jobs := make(chan string)
	result := make(chan attemptResult, 1)
	var once sync.Once
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for candidate := range jobs {
				mnemonics, err := attempt(record, candidate)
				if errors.Is(err, ErrCandidateRejected) {
					continue
				}
				if err != nil {
					once.Do(func() {
						result <- attemptResult{err: err}
						cancel()
					})
					return
				}
				once.Do(func() {
					result <- attemptResult{password: candidate, mnemonics: mnemonics}
					cancel()
				})
				return
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, candidate := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- candidate:
			}
		}
	}()
	go func() {
		group.Wait()
		close(result)
	}()
	value, ok := <-result
	if !ok {
		return Match{}, ErrNoCandidateMatched
	}
	if value.err != nil {
		return Match{}, value.err
	}
	return Match{Record: record, Password: value.password, Mnemonics: value.mnemonics}, nil
}
