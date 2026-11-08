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
	for i, w := range all {
		require.NotEmptyf(t, w.Name, "wallet at index %d has an empty name", i)
		require.NotEmptyf(t, w.ExtensionID, "wallet %q has an empty extension ID", w.Name)
		previous, taken := extensions[w.ExtensionID]
		require.Falsef(t, taken, "wallets %q and %q share extension ID %q", previous, w.Name, w.ExtensionID)
		extensions[w.ExtensionID] = w.Name
	}

	names := Names()
	assert.Truef(t, slices.IsSorted(names), "registry is not sorted by name: %v", names)
	assert.Lenf(t, slices.Compact(slices.Clone(names)), len(names), "registry contains duplicate names: %v", names)
}

// Every entry is assembled from one package's values, so each piece must belong to the same wallet.
func TestRegistryEntriesAreComplete(t *testing.T) {
	for _, w := range All() {
		assert.Truef(t, strings.HasPrefix(w.Format, w.Name+"-"), "wallet %q carries format %q", w.Name, w.Format)
		assert.NotZerof(t, w.Storage, "wallet %q has no storage kind", w.Name)
		assert.NotNilf(t, w.Extract, "wallet %q has no Extract", w.Name)
		assert.NotNilf(t, w.Parse, "wallet %q has no Parse", w.Name)
	}
}

func TestLookupResolvesEveryRegisteredWallet(t *testing.T) {
	for _, w := range All() {
		found, ok := Lookup(w.Name)
		require.Truef(t, ok, "Lookup(%q) found nothing", w.Name)
		assert.Equalf(t, w.ExtensionID, found.ExtensionID, "Lookup(%q) returned a different wallet", w.Name)
	}
	_, ok := Lookup("not-a-wallet")
	assert.False(t, ok, "Lookup found an unregistered wallet")
}

func TestAllReturnsACopy(t *testing.T) {
	first := All()
	first[0].Name = "changed"
	assert.NotEqual(t, "changed", All()[0].Name, "All() exposed the package registry to mutation")
}
