package trust

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

// The StoredKey types Wallet Core writes; only a mnemonic one holds a recovery phrase.
const (
	storedKeyTypeMnemonic   = "mnemonic"
	storedKeyTypePrivateKey = "private-key"
)

// errStoredKeyMAC is a StoredKey whose MAC rejects the derived key, which is how a wrong unlock secret surfaces
// at the Wallet Core layer.
var errStoredKeyMAC = errors.New("StoredKey MAC verification failed")

// storedKeyJSON is Wallet Core's StoredKey, a Web3 Secret Storage keystore.
type storedKeyJSON struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Crypto struct {
		Cipher       string `json:"cipher"`
		Ciphertext   string `json:"ciphertext"`
		CipherParams struct {
			IV string `json:"iv"`
		} `json:"cipherparams"`
		KDF       string `json:"kdf"`
		KDFParams struct {
			DKLen int    `json:"dklen"`
			N     int    `json:"n"`
			P     int    `json:"p"`
			R     int    `json:"r"`
			Salt  string `json:"salt"`
		} `json:"kdfparams"`
		MAC string `json:"mac"`
	} `json:"crypto"`
}

// storedKey is a parsed StoredKey: AES-128-CTR under a scrypt key, authenticated by a Keccak-256 MAC.
type storedKey struct {
	id         string
	keyType    string
	cipher     string
	kdf        string
	ciphertext []byte
	iv         []byte
	salt       []byte
	mac        []byte
	n, r, p    int
	dkLen      int
}

type storedKeyInspection struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	KDF       string `json:"kdf"`
	N         int    `json:"n"`
	R         int    `json:"r"`
	P         int    `json:"p"`
	DKLen     int    `json:"dklen"`
	Cipher    string `json:"cipher"`
	SaltBytes int    `json:"salt_bytes"`
	IVBytes   int    `json:"iv_bytes"`
	DataBytes int    `json:"data_bytes"`
}

func parseStoredKey(storageID string, raw []byte) (storedKey, error) {
	var stored storedKeyJSON
	if err := json.Unmarshal(raw, &stored); err != nil {
		return storedKey{}, fmt.Errorf("parse StoredKey %q: %w", storageID, err)
	}
	if stored.ID != "" && stored.ID != storageID {
		return storedKey{}, fmt.Errorf("StoredKey ID %q does not match its storage key %q", stored.ID, storageID)
	}
	if stored.Type != storedKeyTypeMnemonic && stored.Type != storedKeyTypePrivateKey {
		return storedKey{}, fmt.Errorf("unsupported StoredKey type %q", stored.Type)
	}
	if stored.Crypto.KDF != "scrypt" || stored.Crypto.Cipher != "aes-128-ctr" {
		return storedKey{}, fmt.Errorf("unsupported StoredKey KDF/cipher %q/%q", stored.Crypto.KDF, stored.Crypto.Cipher)
	}
	params := stored.Crypto.KDFParams
	if !safeScryptParams(params.N, params.R, params.P, params.DKLen) {
		return storedKey{}, fmt.Errorf("unsafe or unsupported scrypt parameters for StoredKey %q", storageID)
	}
	ciphertext, err := decodeHex(stored.Crypto.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return storedKey{}, fmt.Errorf("invalid ciphertext for StoredKey %q", storageID)
	}
	iv, err := decodeHex(stored.Crypto.CipherParams.IV)
	if err != nil || len(iv) != aes.BlockSize {
		return storedKey{}, fmt.Errorf("invalid IV for StoredKey %q", storageID)
	}
	salt, err := decodeHex(params.Salt)
	if err != nil {
		return storedKey{}, fmt.Errorf("invalid salt for StoredKey %q", storageID)
	}
	mac, err := decodeHex(stored.Crypto.MAC)
	if err != nil || len(mac) != 32 {
		return storedKey{}, fmt.Errorf("invalid MAC for StoredKey %q", storageID)
	}
	return storedKey{
		id: storageID, keyType: stored.Type, cipher: stored.Crypto.Cipher, kdf: stored.Crypto.KDF,
		ciphertext: ciphertext, iv: iv, salt: salt, mac: mac,
		n: params.N, r: params.R, p: params.P, dkLen: params.DKLen,
	}, nil
}

// safeScryptParams bounds what a crafted bundle could make each password attempt cost.
func safeScryptParams(n, r, p, dkLen int) bool {
	powerOfTwo := n >= 2 && n&(n-1) == 0
	return dkLen == 32 && powerOfTwo && n <= 1<<20 && r > 0 && p > 0 && int64(r)*int64(p) < 1<<30
}

func (k storedKey) holdsMnemonic() bool {
	return k.keyType == storedKeyTypeMnemonic
}

// decrypt verifies the MAC before decrypting, so a wrong secret is errStoredKeyMAC and never garbage.
func (k storedKey) decrypt(password string) ([]byte, error) {
	derived, err := scrypt.Key([]byte(password), k.salt, k.n, k.r, k.p, k.dkLen)
	if err != nil {
		return nil, fmt.Errorf("derive StoredKey %q key: %w", k.id, err)
	}
	defer clear(derived)
	mac := sha3.NewLegacyKeccak256()
	mac.Write(derived[16:32])
	mac.Write(k.ciphertext)
	if subtle.ConstantTimeCompare(mac.Sum(nil), k.mac) != 1 {
		return nil, fmt.Errorf("%w: StoredKey %q", errStoredKeyMAC, k.id)
	}
	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(k.ciphertext))
	cipher.NewCTR(block, k.iv).XORKeyStream(plaintext, k.ciphertext)
	return plaintext, nil
}

func (k storedKey) inspect() storedKeyInspection {
	return storedKeyInspection{
		ID: k.id, Type: k.keyType, KDF: k.kdf, N: k.n, R: k.r, P: k.p, DKLen: k.dkLen, Cipher: k.cipher,
		SaltBytes: len(k.salt), IVBytes: len(k.iv), DataBytes: len(k.ciphertext),
	}
}
