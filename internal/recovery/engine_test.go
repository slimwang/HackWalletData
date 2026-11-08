package recovery

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// fakeVault unlocks with password, fails every attempt with err when set, and counts its attempts.
type fakeVault struct {
	password string
	err      error
	attempts atomic.Int32
}

func (v *fakeVault) Describe() vault.Description { return vault.Description{} }

func (v *fakeVault) Unlock(password string) ([]string, error) {
	v.attempts.Add(1)
	switch {
	case v.err != nil:
		return nil, v.err
	case password != v.password:
		return nil, vault.ErrCandidateRejected
	default:
		return []string{"mnemonic for " + password}, nil
	}
}

func TestRunMatchesACandidateAndReportsAFailureBesideIt(t *testing.T) {
	malformed := errors.New("malformed vault")
	targets := []Target{
		{Record: vault.Record{ID: "one"}, Vault: &fakeVault{password: "correct"}},
		{Record: vault.Record{ID: "two"}, Vault: &fakeVault{err: malformed}},
	}

	outcome, err := Run(t.Context(), targets, []string{"bad", "correct"}, 0)
	require.NoError(t, err)

	require.Len(t, outcome.Matches, 1)
	assert.Equal(t, "one", outcome.Matches[0].Record.ID)
	assert.Equal(t, "correct", outcome.Matches[0].Password)
	assert.Equal(t, []string{"mnemonic for correct"}, outcome.Matches[0].Mnemonics)
	require.Len(t, outcome.Failures, 1)
	assert.Equal(t, "two", outcome.Failures[0].Record.ID)
	require.ErrorIs(t, outcome.Failures[0].Err, malformed)
}

func TestRunReportsNoMatchAfterTryingEveryCandidate(t *testing.T) {
	fake := &fakeVault{password: "absent"}

	outcome, err := Run(t.Context(), []Target{{Record: vault.Record{ID: "one"}, Vault: fake}}, []string{"a", "b", "c"}, 2)
	require.NoError(t, err)

	assert.Empty(t, outcome.Matches)
	require.Len(t, outcome.Failures, 1)
	require.ErrorIs(t, outcome.Failures[0].Err, ErrNoCandidateMatched)
	assert.Equal(t, int32(3), fake.attempts.Load())
}

func TestRunWithoutCandidates(t *testing.T) {
	outcome, err := Run(t.Context(), []Target{{Record: vault.Record{ID: "one"}, Vault: &fakeVault{}}}, nil, 0)
	require.NoError(t, err)

	require.Len(t, outcome.Failures, 1)
	require.ErrorIs(t, outcome.Failures[0].Err, ErrNoCandidateMatched)
}

// A single worker tries candidates in order, so the first matching one stops the rest.
func TestRunStopsAtTheFirstMatch(t *testing.T) {
	fake := &fakeVault{password: "b"}

	outcome, err := Run(t.Context(), []Target{{Vault: fake}}, []string{"a", "b", "c", "d"}, 1)
	require.NoError(t, err)

	require.Len(t, outcome.Matches, 1)
	assert.Equal(t, int32(2), fake.attempts.Load())
}

func TestRunStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := Run(ctx, []Target{{Vault: &fakeVault{password: "a"}}}, []string{"a"}, 1)

	require.ErrorIs(t, err, context.Canceled)
}
