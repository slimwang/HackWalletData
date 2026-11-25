package recovery

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

// fakeVault unlocks with password, fails every attempt with err when set, and counts its attempts.
type fakeVault struct {
	password    string
	err         error
	description vault.Description
	attempts    atomic.Int32
}

func (v *fakeVault) Describe() vault.Description { return v.description }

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

// blockingVault rejects every candidate, but holds each attempt until release closes.
type blockingVault struct {
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
	attempts atomic.Int32
}

func (v *blockingVault) Describe() vault.Description { return vault.Description{} }

func (v *blockingVault) Unlock(string) ([]string, error) {
	v.attempts.Add(1)
	v.once.Do(func() { close(v.started) })
	<-v.release
	return nil, vault.ErrCandidateRejected
}

// Ctrl-C during an attempt stops the run once the attempts in flight return, without trying the rest.
func TestUnlockStopsWhenCanceledMidAttempt(t *testing.T) {
	const candidateCount = 100
	ctx, cancel := context.WithCancel(t.Context())
	blocking := &blockingVault{started: make(chan struct{}), release: make(chan struct{})}
	go func() {
		<-blocking.started
		cancel()
		close(blocking.release)
	}()

	_, err := Unlock(ctx, blocking, make([]string, candidateCount), 2)

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, blocking.attempts.Load(), int32(candidateCount))
}

// Several workers can match at once; the first answer wins and the others return without blocking.
func TestUnlockReturnsOneAnswerWhenSeveralCandidatesMatch(t *testing.T) {
	candidates := make([]string, 64)
	for i := range candidates {
		candidates[i] = "correct"
	}

	mnemonics, err := Unlock(t.Context(), &fakeVault{password: "correct"}, candidates, 8)

	require.NoError(t, err)
	assert.Equal(t, []string{"mnemonic for correct"}, mnemonics)
}

func layers(kdfs ...vault.KDF) vault.Description {
	description := vault.Description{}
	for _, kdf := range kdfs {
		description.Layers = append(description.Layers, vault.Layer{Name: "layer", KDF: kdf})
	}
	return description
}

// The costliest vaults in the lab stay within bounds.
func TestUnlockAcceptsTheCostOfEveryLabVault(t *testing.T) {
	fake := &fakeVault{password: "correct", description: layers(
		vault.KDF{Algorithm: vault.PBKDF2SHA256, Iterations: 661791, KeyBytes: 32},
		vault.KDF{Algorithm: vault.PBKDF2SHA256, Iterations: 900000, KeyBytes: 32},
		vault.KDF{Algorithm: vault.PBKDF2SHA512, Iterations: 210000, KeyBytes: 512},
		vault.KDF{Algorithm: vault.Scrypt, N: 16384, R: 8, P: 4, KeyBytes: 32},
	)}

	_, err := Unlock(t.Context(), fake, []string{"correct"}, 1)

	require.NoError(t, err)
}

// A raw vault records its own cost, so a crafted one is refused before a single candidate is tried.
func TestUnlockRefusesACostOutOfBounds(t *testing.T) {
	for _, testCase := range []struct {
		name string
		kdf  vault.KDF
	}{
		{"too many iterations", vault.KDF{Algorithm: vault.PBKDF2SHA256, Iterations: 2_000_000_000, KeyBytes: 32}},
		{"no iterations", vault.KDF{Algorithm: vault.PBKDF2SHA256, KeyBytes: 32}},
		{"iterations multiplied by key blocks", vault.KDF{Algorithm: vault.PBKDF2SHA512, Iterations: 2_000_000, KeyBytes: 512}},
		{"oversized key", vault.KDF{Algorithm: vault.PBKDF2SHA256, Iterations: 1, KeyBytes: 1 << 30}},
		{"scrypt memory", vault.KDF{Algorithm: vault.Scrypt, N: 1 << 21, R: 8, P: 1, KeyBytes: 32}},
		{"scrypt parallelism", vault.KDF{Algorithm: vault.Scrypt, N: 16384, R: 8, P: 1 << 20, KeyBytes: 32}},
		{"scrypt overflow", vault.KDF{Algorithm: vault.Scrypt, N: 1 << 62, R: 1 << 62, P: 1, KeyBytes: 32}},
		{"unknown derivation", vault.KDF{Algorithm: "argon2id", KeyBytes: 32}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fake := &fakeVault{password: "correct", description: layers(testCase.kdf)}

			_, err := Unlock(t.Context(), fake, []string{"correct"}, 1)

			require.ErrorIs(t, err, ErrCostOutOfBounds)
			assert.Zero(t, fake.attempts.Load(), "no candidate may be tried")
		})
	}
}
