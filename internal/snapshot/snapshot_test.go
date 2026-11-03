package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

const storagePath = "Default/Local Extension Settings/extension-id"

func TestCaptureCopiesOpenLevelDBWithoutModifyingSource(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, filepath.FromSlash(storagePath))
	require.NoError(t, os.MkdirAll(source, 0o700))
	db, err := leveldb.OpenFile(source, nil)
	require.NoError(t, err)
	value, err := json.Marshal(map[string]string{"vault": `{"data":"value"}`})
	require.NoError(t, err)
	require.NoError(t, db.Put([]byte("KeyringController"), value, nil))
	defer db.Close()

	before := readDirectory(t, source)
	snapshotDir, err := Temp()
	require.NoError(t, err)
	defer func() { assert.NoError(t, snapshotDir.Close()) }()
	require.NoError(t, snapshotDir.Capture(context.Background(), []File{
		{UserDataDirID: "chrome", UserDataDirPath: base, RelativePath: storagePath},
	}))

	copied, err := snapshotDir.Snapshot("chrome").Path(storagePath)
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(copied, "LOCK"))
	require.ErrorIs(t, err, fs.ErrNotExist, "LOCK must not be copied")
	copiedDB, err := leveldb.OpenFile(copied, nil)
	require.NoError(t, err)
	copiedValue, err := copiedDB.Get([]byte("KeyringController"), nil)
	require.NoError(t, errors.Join(err, copiedDB.Close()))
	assert.JSONEq(t, string(value), string(copiedValue))
	assert.Equal(t, before, readDirectory(t, source), "capture modified source files")
}

func TestCloseRemovesEveryCopy(t *testing.T) {
	base := t.TempDir()
	writeLevelDBMarker(t, filepath.Join(base, filepath.FromSlash(storagePath)))
	snapshotDir, err := Temp()
	require.NoError(t, err)
	require.NoError(t, snapshotDir.Capture(context.Background(), []File{
		{UserDataDirID: "chrome", UserDataDirPath: base, RelativePath: storagePath},
	}))

	require.NoError(t, snapshotDir.Close())
	_, err = os.Stat(snapshotDir.path)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// A storage dir gone since planning reads as never captured, which the pipeline takes as absent, not an error.
func TestPathReportsAFileGoneBeforeCapture(t *testing.T) {
	snapshotDir, err := Temp()
	require.NoError(t, err)
	defer func() { assert.NoError(t, snapshotDir.Close()) }()
	require.NoError(t, snapshotDir.Capture(context.Background(), []File{
		{UserDataDirID: "chrome", UserDataDirPath: t.TempDir(), RelativePath: storagePath},
	}))

	_, err = snapshotDir.Snapshot("chrome").Path(storagePath)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestPathReportsTheCopyFailureAndKeepsNoPartialCopy(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(base, filepath.FromSlash(storagePath)), 0o700))
	snapshotDir, err := Temp()
	require.NoError(t, err)
	defer func() { assert.NoError(t, snapshotDir.Close()) }()
	require.NoError(t, snapshotDir.Capture(context.Background(), []File{
		{UserDataDirID: "chrome", UserDataDirPath: base, RelativePath: storagePath},
	}))

	_, err = snapshotDir.Snapshot("chrome").Path(storagePath)
	require.EqualError(t, err, "no LevelDB files found")
	_, err = os.Stat(filepath.Join(snapshotDir.path, "chrome", filepath.FromSlash(storagePath)))
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestCaptureStopsWhenCanceled(t *testing.T) {
	snapshotDir, err := Temp()
	require.NoError(t, err)
	defer func() { assert.NoError(t, snapshotDir.Close()) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = snapshotDir.Capture(ctx, []File{{UserDataDirID: "chrome", UserDataDirPath: t.TempDir(), RelativePath: storagePath}})
	require.ErrorIs(t, err, context.Canceled)
}

func TestLocalPathStaysInsideItsUserDataDir(t *testing.T) {
	for _, testCase := range []struct{ id, relativePath string }{
		{"chrome", "../edge/Default"},
		{"chrome", "/etc"},
		{"..", "Default"},
		{"chrome/x", "Default"},
		{"chrome", ""},
	} {
		_, err := localPath(testCase.id, testCase.relativePath)
		require.Errorf(t, err, "%q in %q", testCase.relativePath, testCase.id)
	}
	got, err := localPath("chrome", storagePath)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join("chrome", filepath.FromSlash(storagePath)), got)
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
	require.NoError(t, err)
	assert.Equal(t, 3, calls)
}

func TestRetryWhileSourceChangesGivesUpAfterAllAttempts(t *testing.T) {
	calls := 0
	err := retryWhileSourceChanges(func(int) error {
		calls++
		return fmt.Errorf("%w: 000001.log", errSourceChanged)
	})
	require.ErrorIs(t, err, errSourceChanged)
	assert.Equal(t, copyAttempts, calls)
}

// A missing directory or a permission problem is not transient; retrying it
// would just delay the failure.
func TestRetryWhileSourceChangesDoesNotRetryOtherErrors(t *testing.T) {
	calls := 0
	sentinel := errors.New("no LevelDB files found")
	err := retryWhileSourceChanges(func(int) error {
		calls++
		return sentinel
	})
	require.ErrorIs(t, err, sentinel)
	assert.Equal(t, 1, calls)
}

func TestCopySucceedsOnStableSource(t *testing.T) {
	source := t.TempDir()
	writeLevelDBMarker(t, source)
	destination := filepath.Join(t.TempDir(), "copy")
	require.NoError(t, Copy(source, destination))
	_, err := os.Stat(filepath.Join(destination, "CURRENT"))
	assert.NoError(t, err)
}

func writeLevelDBMarker(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "CURRENT"), []byte("MANIFEST-000001\n"), 0o600))
}

func readDirectory(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	result := make(map[string][]byte)
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "LOCK" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		result[entry.Name()] = data
	}
	return result
}
