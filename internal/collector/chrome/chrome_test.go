package chrome

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"
)

func TestCollectFromBaseCopiesTargetsWithoutModifyingSource(t *testing.T) {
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
	value, _ := json.Marshal(map[string]string{"vault": `{"data":"value"}`})
	if err := db.Put([]byte("KeyringController"), value, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before := readDirectory(t, source)
	targets, warnings, cleanup, err := CollectFromBase(context.Background(), base, map[string]ExtensionLocation{
		"wallet": {ID: extensionID, Storage: LocalExtensionSettings},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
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
	after := readDirectory(t, source)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("collection modified source files")
	}
}

func TestCollectFromBaseCopiesIndexedDBTarget(t *testing.T) {
	base := t.TempDir()
	extensionID := "extension-id"
	source := filepath.Join(base, "Default", "IndexedDB", "chrome-extension_"+extensionID+"_0.indexeddb.leveldb")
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
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	targets, warnings, cleanup, err := CollectFromBase(context.Background(), base, map[string]ExtensionLocation{
		"wallet": {ID: extensionID, Storage: IndexedDB},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if len(warnings) != 0 || len(targets) != 1 {
		t.Fatalf("targets=%#v warnings=%#v", targets, warnings)
	}
	if !isLevelDBDir(targets[0].TempDir) {
		t.Fatal("copied IndexedDB target is not a LevelDB directory")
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
		if entry.IsDir() {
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
