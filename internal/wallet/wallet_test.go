package wallet

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryIdentitiesAreUniqueAndSorted(t *testing.T) {
	all := All()
	require.NotEmpty(t, all, "registry is empty")

	extensions := make(map[string]string, len(all))
	for i, registered := range all {
		require.NotEmptyf(t, registered.Name, "wallet at index %d has an empty name", i)
		require.NotEmptyf(t, registered.ExtensionID, "wallet %q has an empty extension ID", registered.Name)
		previous, taken := extensions[registered.ExtensionID]
		require.Falsef(t, taken, "wallets %q and %q share extension ID %q", previous, registered.Name, registered.ExtensionID)
		extensions[registered.ExtensionID] = registered.Name
	}

	names := Names()
	assert.Truef(t, slices.IsSorted(names), "registry is not sorted by name: %v", names)
	assert.Lenf(t, slices.Compact(slices.Clone(names)), len(names), "registry contains duplicate names: %v", names)
}

// Every entry is assembled from one package's values, so each piece must belong to the same wallet.
func TestRegistryEntriesAreComplete(t *testing.T) {
	for _, registered := range All() {
		assert.Truef(t, strings.HasPrefix(registered.Format, registered.Name+"-"), "wallet %q carries format %q", registered.Name, registered.Format)
		assert.NotZerof(t, registered.Storage, "wallet %q has no storage kind", registered.Name)
		assert.NotNilf(t, registered.Extract, "wallet %q has no Extract", registered.Name)
		assert.NotNilf(t, registered.Parse, "wallet %q has no Parse", registered.Name)
	}
}

func TestLookupResolvesEveryRegisteredWallet(t *testing.T) {
	for _, registered := range All() {
		found, ok := Lookup(registered.Name)
		require.Truef(t, ok, "Lookup(%q) found nothing", registered.Name)
		assert.Equalf(t, registered.ExtensionID, found.ExtensionID, "Lookup(%q) returned a different wallet", registered.Name)
	}
	_, ok := Lookup("not-a-wallet")
	assert.False(t, ok, "Lookup found an unregistered wallet")
}

func TestAllReturnsACopy(t *testing.T) {
	first := All()
	first[0].Name = "changed"
	assert.NotEqual(t, "changed", All()[0].Name, "All() exposed the package registry to mutation")
}
