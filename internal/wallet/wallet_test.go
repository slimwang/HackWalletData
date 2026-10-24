package wallet

import (
	"slices"
	"strings"
	"testing"
)

func TestRegistryIdentitiesAreUniqueAndSorted(t *testing.T) {
	all := All()
	if len(all) == 0 {
		t.Fatal("registry is empty")
	}

	names := make([]string, len(all))
	extensions := make(map[string]string, len(all))
	for i, supported := range all {
		name := supported.Name()
		if name == "" {
			t.Fatalf("wallet at index %d has an empty name", i)
		}
		names[i] = name

		id := supported.ExtensionID()
		if id == "" {
			t.Fatalf("wallet %q has an empty extension ID", name)
		}
		if previous, taken := extensions[id]; taken {
			t.Fatalf("wallets %q and %q share extension ID %q", previous, name, id)
		}
		extensions[id] = name
	}

	if !slices.IsSorted(names) {
		t.Errorf("registry is not sorted by name: %v", names)
	}
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Errorf("registry contains duplicate names: %v", names)
	}
}

func TestLookupResolvesEveryRegisteredWallet(t *testing.T) {
	for _, supported := range All() {
		found, ok := Lookup(supported.Name())
		if !ok {
			t.Errorf("Lookup(%q) found nothing", supported.Name())
			continue
		}
		if found.ExtensionID() != supported.ExtensionID() {
			t.Errorf("Lookup(%q) returned extension ID %q, want %q",
				supported.Name(), found.ExtensionID(), supported.ExtensionID())
		}
	}
	if _, ok := Lookup("not-a-wallet"); ok {
		t.Error("Lookup found an unregistered wallet")
	}
}

func TestNamesListsEveryWallet(t *testing.T) {
	names := strings.Split(Names(), "|")
	if len(names) != len(All()) {
		t.Fatalf("Names() listed %d wallets, want %d", len(names), len(All()))
	}
	for _, supported := range All() {
		if !slices.Contains(names, supported.Name()) {
			t.Errorf("Names() omitted %q", supported.Name())
		}
	}
}

func TestAllReturnsACopy(t *testing.T) {
	first := All()
	first[0] = nil
	if All()[0] == nil {
		t.Error("All() exposed the package registry to mutation")
	}
}
