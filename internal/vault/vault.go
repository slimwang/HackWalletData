package vault

import (
	"errors"
	"fmt"
)

var ErrNotFound = errors.New("no vault in extension storage")

var ErrCandidateRejected = errors.New("candidate rejected")

type Encrypted interface {
	Describe() Description

	Unlock(password string) ([]string, error)
}

type AuthenticationMethod string

const (
	AuthenticationPassword         AuthenticationMethod = "password"
	AuthenticationWebAuthnPlatform AuthenticationMethod = "webauthn-platform"
)

type UnsupportedAuthenticationError struct {
	Method AuthenticationMethod
}

func (e *UnsupportedAuthenticationError) Error() string {
	return fmt.Sprintf("authentication method %q is not supported", e.Method)
}
