package chrome

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/slimwang/HackWalletData/internal/types"

	"github.com/syndtr/goleveldb/leveldb"
)

func TestCollectFromBaseCopiesOpenTargetsWithoutModifyingSource(t *testing.T) {
	base := t.TempDir()
	extensionID := "extension-id"
	source := filepath.Join(base, "Default", "Local Extension Settings", extensionID)
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := leveldb.OpenFile(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	value := mustMarshal(t, map[string]string{"vault": `{"data":"value"}`})
	if err := db.Put([]byte("KeyringController"), value, nil); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before := readDirectory(t, source)
	targets, warnings, cleanup, err := CollectFromBase(context.Background(), base, map[string]ExtensionLocation{
		"wallet": {ID: extensionID, Storage: types.LocalExtensionSettings},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	}()
	if len(warnings) != 0 || len(targets) != 1 {
		t.Fatalf("targets=%#v warnings=%#v", targets, warnings)
	}
	if targets[0].Wallet != "wallet" || targets[0].Profile != "Default" {
		t.Fatalf("unexpected target: %#v", targets[0])
	}
	if _, err := os.Stat(filepath.Join(targets[0].TempDir, "LOCK")); !os.IsNotExist(err) {
		t.Fatal("LOCK must not be copied")
	}
	if !isLevelDBDir(targets[0].TempDir) {
		t.Fatal("copied target is not a LevelDB directory")
	}
	copiedDB, err := leveldb.OpenFile(targets[0].TempDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	copiedValue, err := copiedDB.Get([]byte("KeyringController"), nil)
	if err != nil {
		_ = copiedDB.Close()
		t.Fatal(err)
	}
	if err := copiedDB.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(copiedValue, value) {
		t.Fatalf("copied value = %q, want %q", copiedValue, value)
	}
	after := readDirectory(t, source)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("collection modified source files")
	}
}

func TestCollectFromBaseCopiesOpenIndexedDBTarget(t *testing.T) {
	base := t.TempDir()
	extensionID := "extension-id"
	source := filepath.Join(base, "Default", indexedDBDir, "chrome-extension_"+extensionID+"_0.indexeddb.leveldb")
	if err := os.MkdirAll(source, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := leveldb.OpenFile(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Put([]byte("binary-key"), []byte("binary-value"), nil); err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	targets, warnings, cleanup, err := CollectFromBase(context.Background(), base, map[string]ExtensionLocation{
		"wallet": {ID: extensionID, Storage: types.IndexedDB},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	}()
	if len(warnings) != 0 || len(targets) != 1 {
		t.Fatalf("targets=%#v warnings=%#v", targets, warnings)
	}
	if !isLevelDBDir(targets[0].TempDir) {
		t.Fatal("copied IndexedDB target is not a LevelDB directory")
	}
	copiedDB, err := leveldb.OpenFile(targets[0].TempDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	copiedValue, err := copiedDB.Get([]byte("binary-key"), nil)
	if err != nil {
		_ = copiedDB.Close()
		t.Fatal(err)
	}
	if err := copiedDB.Close(); err != nil {
		t.Fatal(err)
	}
	if string(copiedValue) != "binary-value" {
		t.Fatalf("copied value = %q", copiedValue)
	}
}

func readDirectory(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string][]byte)
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "LOCK" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		result[entry.Name()] = data
	}
	return result
}

func mustMarshal(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Chrome stays open during collection, so a directory it is still writing to
// must be retried rather than abandoned on the first inconsistent read.
func TestRetryWhileSourceChangesSucceedsAfterSourceSettles(t *testing.T) {
	calls := 0
	err := retryWhileSourceChanges(func(int) error {
		calls++
		if calls < 3 {
			return fmt.Errorf("%w: 000001.log", errSourceChanged)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Errorf("attempted %d times, want 3", calls)
	}
}

func TestRetryWhileSourceChangesGivesUpAfterAllAttempts(t *testing.T) {
	calls := 0
	err := retryWhileSourceChanges(func(int) error {
		calls++
		return fmt.Errorf("%w: 000001.log", errSourceChanged)
	})
	if !errors.Is(err, errSourceChanged) {
		t.Fatalf("returned %v, want errSourceChanged", err)
	}
	if calls != copyAttempts {
		t.Errorf("attempted %d times, want %d", calls, copyAttempts)
	}
}

// A missing directory or a permission problem is not transient; retrying it
// would just delay the warning.
func TestRetryWhileSourceChangesDoesNotRetryOtherErrors(t *testing.T) {
	calls := 0
	sentinel := errors.New("no LevelDB files found")
	err := retryWhileSourceChanges(func(int) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("returned %v, want %v", err, sentinel)
	}
	if calls != 1 {
		t.Errorf("attempted %d times, want 1", calls)
	}
}

func TestCopyConsistentDirectorySucceedsOnStableSource(t *testing.T) {
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "CURRENT"), []byte("MANIFEST-000001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "copy")
	if err := copyConsistentDirectory(source, destination); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(destination, "CURRENT")); err != nil {
		t.Fatal(err)
	}
}

func TestExtensionStorageDirUsesChromeOnDiskNames(t *testing.T) {
	const extensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"
	for _, testCase := range []struct {
		storage types.StorageKind
		want    string
	}{
		{types.LocalExtensionSettings, filepath.Join("base", "Default", "Local Extension Settings", extensionID)},
		{types.IndexedDB, filepath.Join("base", "Default", "IndexedDB", "chrome-extension_"+extensionID+"_0.indexeddb.leveldb")},
	} {
		got, err := extensionStorageDir("base", "Default", ExtensionLocation{ID: extensionID, Storage: testCase.storage})
		if err != nil {
			t.Fatalf("%s: %v", testCase.storage, err)
		}
		if got != testCase.want {
			t.Errorf("%s:\n got %s\nwant %s", testCase.storage, got, testCase.want)
		}
	}
}
