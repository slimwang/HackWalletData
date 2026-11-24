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

func TestUnlockFindsTheMatchingCandidate(t *testing.T) {
	mnemonics, err := Unlock(t.Context(), &fakeVault{password: "correct"}, []string{"bad", "correct"}, 0)

	require.NoError(t, err)
	assert.Equal(t, []string{"mnemonic for correct"}, mnemonics)
}

// An error other than a rejected candidate would repeat for every candidate, so it ends the attempt.
func TestUnlockReportsAFailureNoCandidateWouldChange(t *testing.T) {
	malformed := errors.New("malformed vault")

	_, err := Unlock(t.Context(), &fakeVault{err: malformed}, []string{"a", "b"}, 1)

	require.ErrorIs(t, err, malformed)
}

func TestUnlockReportsNoMatchAfterTryingEveryCandidate(t *testing.T) {
	fake := &fakeVault{password: "absent"}

	_, err := Unlock(t.Context(), fake, []string{"a", "b", "c"}, 2)

	require.ErrorIs(t, err, ErrNoCandidateMatched)
	assert.Equal(t, int32(3), fake.attempts.Load())
}

func TestUnlockWithoutCandidates(t *testing.T) {
	_, err := Unlock(t.Context(), &fakeVault{}, nil, 0)

	require.ErrorIs(t, err, ErrNoCandidateMatched)
}

// A single worker tries candidates in order, so the first matching one stops the rest.
func TestUnlockStopsAtTheFirstMatch(t *testing.T) {
	fake := &fakeVault{password: "b"}

	_, err := Unlock(t.Context(), fake, []string{"a", "b", "c", "d"}, 1)

	require.NoError(t, err)
	assert.Equal(t, int32(2), fake.attempts.Load())
}

func TestUnlockStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := Unlock(ctx, &fakeVault{password: "a"}, []string{"a"}, 1)

	require.ErrorIs(t, err, context.Canceled)
}
