package vault

import "errors"

// ErrCandidateRejected reports a password candidate that decryption refused.
// Wallet implementations return it so the recovery engine can tell a wrong
// password apart from a genuine failure.
var ErrCandidateRejected = errors.New("candidate rejected")
