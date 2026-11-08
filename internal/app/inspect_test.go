package app

import (
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slimwang/hackwalletdata/internal/vault"
)

func TestInspectedVaultFlattensItsDescription(t *testing.T) {
	described := InspectedVault{ID: "vault-1", Description: &vault.Description{Authentication: vault.AuthenticationPassword}}
	failed := InspectedVault{ID: "vault-2", Error: "unsupported"}

	data, err := json.Marshal([]InspectedVault{described, failed})

	require.NoError(t, err)
	assert.JSONEq(t, `[
		{"id":"vault-1","wallet":"","browser":"","profile":"","format":"","authentication":"password","layers":[]},
		{"id":"vault-2","wallet":"","browser":"","profile":"","format":"","error":"unsupported"}
	]`, string(data))
}
