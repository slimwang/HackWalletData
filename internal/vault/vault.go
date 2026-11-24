// Package vault is what a wallet package hands the pipeline: the sealed vault it parses a raw vault into, how that vault
// is encrypted, and the errors that tell a missing vault and a wrong password from a failure.
package vault

import (
	"errors"
	"fmt"
)

// ErrNotFound reports extension storage that holds no entry the wallet keeps a vault in, as before onboarding.
var ErrNotFound = errors.New("no vault in extension storage")

// ErrCandidateRejected reports a password candidate that decryption refused, so recovery can tell a wrong
// password apart from a genuine failure.
var ErrCandidateRejected = errors.New("candidate rejected")

// Encrypted is a parsed but still-sealed vault: described without a password, unlocked with one. Unlock must be
// safe to call concurrently, as recovery tries several candidates at once.
type Encrypted interface {
	// Describe reports how the vault is encrypted, from the raw vault alone.
	Describe() Description

	// Unlock returns the vault's checksum-valid mnemonics, or ErrCandidateRejected when password is wrong.
	Unlock(password string) ([]string, error)
}

// AuthenticationMethod is what a wallet asks for before it decrypts its vault.
type AuthenticationMethod string

const (
	AuthenticationPassword         AuthenticationMethod = "password"
	AuthenticationWebAuthnPlatform AuthenticationMethod = "webauthn-platform"
)

// UnsupportedAuthenticationError means the vault was collected and parsed, but unlocking it needs an
// authentication provider this build cannot use, so no password candidate can succeed.
type UnsupportedAuthenticationError struct {
	Method AuthenticationMethod
}

func (e *UnsupportedAuthenticationError) Error() string {
	return fmt.Sprintf("authentication method %q is not supported", e.Method)
}
