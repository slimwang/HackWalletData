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

	names := make([]string, len(all))
	extensions := make(map[string]string, len(all))
	for i, supported := range all {
		name := supported.Name()
		require.NotEmptyf(t, name, "wallet at index %d has an empty name", i)
		names[i] = name

		id := supported.ExtensionID()
		require.NotEmptyf(t, id, "wallet %q has an empty extension ID", name)
		previous, taken := extensions[id]
		require.Falsef(t, taken, "wallets %q and %q share extension ID %q", previous, name, id)
		extensions[id] = name
	}

	assert.Truef(t, slices.IsSorted(names), "registry is not sorted by name: %v", names)
	assert.Lenf(t, slices.Compact(slices.Clone(names)), len(names), "registry contains duplicate names: %v", names)
}

func TestLookupResolvesEveryRegisteredWallet(t *testing.T) {
	for _, supported := range All() {
		found, ok := Lookup(supported.Name())
		require.Truef(t, ok, "Lookup(%q) found nothing", supported.Name())
		assert.Equalf(t, supported.ExtensionID(), found.ExtensionID(), "Lookup(%q) returned a different wallet", supported.Name())
	}
	_, ok := Lookup("not-a-wallet")
	assert.False(t, ok, "Lookup found an unregistered wallet")
}

func TestNamesListsEveryWallet(t *testing.T) {
	names := strings.Split(Names(), "|")
	require.Len(t, names, len(All()))
	for _, supported := range All() {
		assert.Containsf(t, names, supported.Name(), "Names() omitted %q", supported.Name())
	}
}

func TestAllReturnsACopy(t *testing.T) {
	first := All()
	first[0] = nil
	assert.NotNil(t, All()[0], "All() exposed the package registry to mutation")
}
