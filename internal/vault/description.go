package vault

// Description is what inspect reports about a sealed vault, from its raw vault alone. Every wallet describes its vault
// in these terms, so vaults of unrelated formats compare side by side.
type Description struct {
	Authentication AuthenticationMethod `json:"authentication"`
	Layers         []Layer              `json:"layers"`            // in unlock order: the password opens the first
	Details        any                  `json:"details,omitempty"` // wallet-specific facts that are not a layer
}

// Layer is one sealed layer of a vault: a key derivation, and the cipher the derived key opens.
type Layer struct {
	Name   string `json:"name"`
	KDF    KDF    `json:"kdf"`
	Cipher Cipher `json:"cipher,omitzero"` // zero for a layer that only derives a secret for the next one
}

// KDFAlgorithm names a key derivation as inspect reports it.
type KDFAlgorithm string

const (
	PBKDF2SHA256 KDFAlgorithm = "pbkdf2-sha256"
	PBKDF2SHA512 KDFAlgorithm = "pbkdf2-sha512"
	Scrypt       KDFAlgorithm = "scrypt"
)

// KDF is a key derivation and its cost parameters: Iterations for PBKDF2, N, R and P for scrypt.
type KDF struct {
	Algorithm  KDFAlgorithm `json:"algorithm"`
	Iterations int          `json:"iterations,omitzero"`
	N          int          `json:"n,omitzero"`
	R          int          `json:"r,omitzero"`
	P          int          `json:"p,omitzero"`
	SaltBytes  int          `json:"salt_bytes"`
	KeyBytes   int          `json:"key_bytes"`
	Params     ParamSource  `json:"params"`
}

// ParamSource says where a KDF's cost parameters come from. A wallet that changes a parameter this build does not
// read makes every password look wrong, so an assumed value is never presented as a recorded one.
type ParamSource string

const (
	ParamsRecorded ParamSource = "recorded" // read from the raw vault
	ParamsDefault  ParamSource = "default"  // absent from the raw vault; what the wallet used before recording it
	ParamsAssumed  ParamSource = "assumed"  // never recorded; taken from the extension's code
)

// CipherAlgorithm names a cipher as inspect reports it.
type CipherAlgorithm string

const (
	AES256GCM        CipherAlgorithm = "aes-256-gcm"
	AES128CTR        CipherAlgorithm = "aes-128-ctr"
	XSalsa20Poly1305 CipherAlgorithm = "xsalsa20-poly1305"
)

// Cipher is the cipher a layer is sealed with. DataBytes is the ciphertext with any authentication tag, and zero
// when the layer stands for several ciphertexts of different sizes.
type Cipher struct {
	Algorithm  CipherAlgorithm `json:"algorithm"`
	NonceBytes int             `json:"nonce_bytes"`
	DataBytes  int             `json:"data_bytes,omitzero"`
}
