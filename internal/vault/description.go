package vault

type Description struct {
	Authentication AuthenticationMethod `json:"authentication"`
	Layers         []Layer              `json:"layers"`
	Details        any                  `json:"details,omitempty"`
}

type Layer struct {
	Name   string `json:"name"`
	KDF    KDF    `json:"kdf"`
	Cipher Cipher `json:"cipher,omitzero"`
}

type KDFAlgorithm string

const (
	PBKDF2SHA256 KDFAlgorithm = "pbkdf2-sha256"
	PBKDF2SHA512 KDFAlgorithm = "pbkdf2-sha512"
	Scrypt       KDFAlgorithm = "scrypt"
)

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

type ParamSource string

const (
	ParamsRecorded ParamSource = "recorded"
	ParamsDefault  ParamSource = "default"
	ParamsAssumed  ParamSource = "assumed"
)

type CipherAlgorithm string

const (
	AES256GCM        CipherAlgorithm = "aes-256-gcm"
	AES128CTR        CipherAlgorithm = "aes-128-ctr"
	XSalsa20Poly1305 CipherAlgorithm = "xsalsa20-poly1305"
)

type Cipher struct {
	Algorithm  CipherAlgorithm `json:"algorithm"`
	NonceBytes int             `json:"nonce_bytes"`
	DataBytes  int             `json:"data_bytes,omitzero"`
}
