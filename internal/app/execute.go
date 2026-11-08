package app

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/indexeddb"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/snapshot"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// Execute handles one user data dir at a time, so at most one dir's copies are on disk, then writes the bundle
// with the summary of every result. Its error means no bundle was written, or is a PartialError when an extraction
// failed beside the bundle.
func Execute(ctx context.Context, plan Plan, options Options, toolVersion string) (Summary, error) {
	var r runner
	err := r.run(ctx, plan)
	summary := Summary{Results: r.results}
	if err != nil {
		return summary, err
	}
	if len(r.vaults) == 0 {
		return summary, errors.New("no supported wallet vault was extracted")
	}
	if err := bundle.Write(options.Output, bundle.New(toolVersion, r.vaults, summary.rows())); err != nil {
		return summary, err
	}
	log.Infof("Archived %d vault(s) to %s", len(r.vaults), options.Output)
	if failures := summary.failures(); failures > 0 {
		return summary, Partialf("%d extraction(s) failed or partial; see the summary", failures)
	}
	return summary, nil
}

// runner is what one run hands the bundle: its results, in output order, and the vaults they extracted.
type runner struct {
	results []Result
	vaults  []vault.Record
}

func (r *runner) run(ctx context.Context, plan Plan) error {
	r.results = append(r.results, plan.Skipped...)
	for _, dir := range plan.Dirs {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("run stopped: %w", err)
		}
		if err := r.runDir(ctx, dir, plan); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) runDir(ctx context.Context, dir browser.UserDataDir, plan Plan) error {
	extractions := extractionsOf(plan, dir.ID)
	if len(extractions) == 0 {
		return nil
	}
	log.Infof("Extracting %s...", dir.Browser.DisplayName)

	snapshotDir, err := snapshot.Temp()
	if err != nil {
		r.failAll(extractions, err)
		return nil
	}
	defer closeSnapshot(snapshotDir)
	if err := snapshotDir.Capture(ctx, filesOf(plan, dir.ID)); err != nil {
		if ctx.Err() != nil {
			return err
		}
		r.failAll(extractions, err)
		return nil
	}
	dirSnapshot := snapshotDir.Snapshot(string(dir.ID))

	profiles := make(map[string]browser.Profile, len(dir.Profiles))
	for _, profile := range dir.Profiles {
		profiles[profile.Name] = profile
	}
	for _, extraction := range extractions {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("run stopped: %w", err)
		}
		r.results = append(r.results, r.extract(dirSnapshot, dir, profiles[extraction.Profile], extraction))
	}
	return nil
}

// extract treats storage gone since planning as absent, as a missing extension is.
func (r *runner) extract(dirSnapshot snapshot.Snapshot, dir browser.UserDataDir, profile browser.Profile, extraction Extraction) Result {
	supported, ok := wallet.Lookup(extraction.Wallet)
	if !ok {
		return Result{Extraction: extraction, Outcome: OutcomeUnsupported}
	}
	levelDBDir, err := capturedStorage(dirSnapshot, dir, profile, supported)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Result{Extraction: extraction, Outcome: OutcomeAbsent}
	case err != nil:
		return Result{Extraction: extraction, Outcome: OutcomeError, Err: fmt.Errorf("copy storage: %w", err)}
	}
	raws, skipped, err := readStorage(levelDBDir, supported)
	var records []vault.Record
	if err == nil {
		records, err = newRecords(supported, dir.Browser.Name, profile.Name, raws)
	}
	r.vaults = append(r.vaults, records...)
	return extractionResult(extraction, len(records), skipped, err)
}

// readStorage opens the captured copy read-only, in the key order its storage kind needs, and extracts from it.
func readStorage(levelDBDir string, supported wallet.Wallet) ([]jsontext.Value, []error, error) {
	options := &opt.Options{ReadOnly: true, ErrorIfMissing: true}
	if supported.Storage == browser.IndexedDB {
		options.Comparer = indexeddb.Comparer{}
	}
	db, err := leveldb.OpenFile(levelDBDir, options)
	if err != nil {
		return nil, nil, fmt.Errorf("open storage copy: %w", err)
	}
	defer db.Close()
	return supported.Extract(db)
}

// newRecords keeps one record per distinct vault, as an extension can hold the same vault under two keys.
func newRecords(supported wallet.Wallet, browserName, profileName string, raws []jsontext.Value) ([]vault.Record, error) {
	var records []vault.Record
	for _, raw := range raws {
		record, err := vault.NewRecord(vault.Record{
			Wallet: supported.Name, Browser: browserName, Profile: profileName, Format: supported.Format, RawVault: raw,
		})
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(records, func(kept vault.Record) bool { return kept.ID == record.ID }) {
			records = append(records, record)
		}
	}
	return records, nil
}

func capturedStorage(dirSnapshot snapshot.Snapshot, dir browser.UserDataDir, profile browser.Profile, supported wallet.Wallet) (string, error) {
	relativePath, err := storagePath(dir, profile, supported)
	if err != nil {
		return "", err
	}
	return dirSnapshot.Path(relativePath)
}

// extractionResult reads storage without a vault as absent, skipped records alone as an error, and skipped
// records beside vaults as partial.
func extractionResult(extraction Extraction, count int, skipped []error, err error) Result {
	result := Result{Extraction: extraction, Count: count, Skipped: skipped}
	switch {
	case errors.Is(err, vault.ErrNotFound) && len(skipped) == 0:
		result.Outcome, result.Err = OutcomeAbsent, err
	case err != nil:
		result.Outcome, result.Err = OutcomeError, err
	case len(skipped) > 0 && count == 0:
		result.Outcome, result.Err = OutcomeError, skipped[0]
	case len(skipped) > 0:
		result.Outcome = OutcomePartial
	default:
		result.Outcome = OutcomeOK
	}
	return result
}

func (r *runner) failAll(extractions []Extraction, err error) {
	for _, extraction := range extractions {
		r.results = append(r.results, Result{Extraction: extraction, Outcome: OutcomeError, Err: err})
	}
}

func extractionsOf(plan Plan, id browser.UserDataDirID) []Extraction {
	var out []Extraction
	for _, extraction := range plan.Extractions {
		if extraction.UserDataDirID == id {
			out = append(out, extraction)
		}
	}
	return out
}

func filesOf(plan Plan, id browser.UserDataDirID) []snapshot.File {
	var out []snapshot.File
	for _, file := range plan.Files {
		if file.UserDataDirID == string(id) {
			out = append(out, file)
		}
	}
	return out
}

func closeSnapshot(snapshotDir *snapshot.Dir) {
	if err := snapshotDir.Close(); err != nil {
		log.Warnf("%v", err)
	}
}
