package keyring

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestMnemonicsDecodesTextAndByteArrays(t *testing.T) {
	byteArray := make([]int, len(testMnemonic))
	for i, value := range []byte(testMnemonic) {
		byteArray[i] = int(value)
	}
	plaintext, err := json.Marshal([]map[string]any{
		{"type": "HD Key Tree", "data": map[string]any{"mnemonic": testMnemonic}},
		{"type": "Simple Key Pair", "data": map[string]any{}},
		{"type": "hd", "data": map[string]any{"mnemonic": byteArray}},
		{"type": "hd", "data": map[string]any{"mnemonic": []int{300}}},
	})
	require.NoError(t, err)

	every, err := Mnemonics(plaintext, "")
	require.NoError(t, err)
	assert.Equal(t, []string{testMnemonic, testMnemonic}, every, "keyrings without a mnemonic, or with bytes out of range, are skipped")

	hdOnly, err := Mnemonics(plaintext, "hd")
	require.NoError(t, err)
	assert.Equal(t, []string{testMnemonic}, hdOnly)
}

func TestMnemonicsRejectsAPlaintextThatIsNotKeyrings(t *testing.T) {
	_, err := Mnemonics([]byte(`{"vaultId":"x"}`), "")
	require.Error(t, err)
}

// An imported account's keyring keeps its private keys as an array, which must not hide the mnemonic beside it.
func TestMnemonicsSkipsAKeyringWhoseDataIsNotAnObject(t *testing.T) {
	plaintext, err := json.Marshal([]map[string]any{
		{"type": "HD Key Tree", "data": map[string]any{"mnemonic": testMnemonic}},
		{"type": "Simple Key Pair", "data": []string{"synthetic-imported-key"}},
	})
	require.NoError(t, err)

	got, err := Mnemonics(plaintext, "")

	require.NoError(t, err)
	assert.Equal(t, []string{testMnemonic}, got)
}
