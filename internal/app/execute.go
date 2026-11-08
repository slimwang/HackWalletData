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
	"github.com/slimwang/hackwalletdata/internal/indexeddb"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/snapshot"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// execute runs the plan one user data dir at a time, so at most one dir's copies are on disk, and returns every
// result with the vaults extracted. Its error means ctx stopped the run.
func execute(ctx context.Context, p plan) (Summary, []vault.Record, error) {
	summary := Summary{Results: slices.Clone(p.skipped)}
	var records []vault.Record
	for _, planned := range p.dirs {
		if err := ctx.Err(); err != nil {
			return summary, records, fmt.Errorf("run stopped: %w", err)
		}
		results, extracted, err := executeDir(ctx, planned)
		summary.Results = append(summary.Results, results...)
		records = append(records, extracted...)
		if err != nil {
			return summary, records, err
		}
	}
	return summary, records, nil
}

// executeDir captures one user data dir's planned storage, then extracts each job from the copies.
func executeDir(ctx context.Context, planned dirPlan) ([]Result, []vault.Record, error) {
	log.Infof("Extracting %s...", planned.dir.Browser.DisplayName)
	paths := make([]string, len(planned.jobs))
	for i, j := range planned.jobs {
		paths[i] = j.storage
	}
	copies, err := snapshot.Capture(ctx, planned.dir.Path, paths)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, err
		}
		return failAll(planned, err), nil, nil
	}
	defer closeCopies(copies)

	var (
		results []Result
		records []vault.Record
	)
	for _, j := range planned.jobs {
		if err := ctx.Err(); err != nil {
			return results, records, fmt.Errorf("run stopped: %w", err)
		}
		result, extracted := extract(copies, planned.dir, j)
		results = append(results, result)
		records = append(records, extracted...)
	}
	return results, records, nil
}

// extract reads one job's captured storage; storage gone since planning is absent, as a missing extension is.
func extract(copies *snapshot.Dir, dir browser.UserDataDir, j job) (Result, []vault.Record) {
	result := newResult(dir, j.profile, j.wallet, 0, nil)
	levelDBDir, err := copies.Path(j.storage)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		result.Outcome = OutcomeAbsent
		return result, nil
	case err != nil:
		result.Outcome, result.Err = OutcomeError, fmt.Errorf("copy storage: %w", err)
		return result, nil
	}
	raws, skipped, err := readStorage(levelDBDir, j.wallet)
	var records []vault.Record
	if err == nil {
		records, err = newRecords(dir.Browser.Name, j.profile.Name, j.wallet, raws)
	}
	result.Vaults, result.Skipped = len(records), skipped
	result.Outcome, result.Err = outcomeOf(len(records), skipped, err)
	return result, records
}

// readStorage opens the captured copy read-only, in the key order its storage kind needs, and extracts from it.
func readStorage(levelDBDir string, w wallet.Wallet) ([]jsontext.Value, []error, error) {
	options := &opt.Options{ReadOnly: true, ErrorIfMissing: true}
	if w.Storage == browser.IndexedDB {
		options.Comparer = indexeddb.Comparer{}
	}
	db, err := leveldb.OpenFile(levelDBDir, options)
	if err != nil {
		return nil, nil, fmt.Errorf("open storage copy: %w", err)
	}
	defer db.Close()
	return w.Extract(db)
}

// newRecords keeps one record per distinct vault, as an extension can hold the same vault under two keys.
func newRecords(browserName, profileName string, w wallet.Wallet, raws []jsontext.Value) ([]vault.Record, error) {
	var records []vault.Record
	for _, raw := range raws {
		record, err := vault.NewRecord(vault.Record{
			Wallet: w.Name, Browser: browserName, Profile: profileName, Format: w.Format, RawVault: raw,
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

// outcomeOf reads storage without a vault as absent, skipped records alone as an error, and skipped records beside
// vaults as partial. It returns the error the result keeps.
func outcomeOf(vaults int, skipped []error, err error) (Outcome, error) {
	switch {
	case errors.Is(err, vault.ErrNotFound) && len(skipped) == 0:
		return OutcomeAbsent, err
	case err != nil:
		return OutcomeError, err
	case len(skipped) > 0 && vaults == 0:
		return OutcomeError, skipped[0]
	case len(skipped) > 0:
		return OutcomePartial, nil
	default:
		return OutcomeOK, nil
	}
}

func failAll(planned dirPlan, err error) []Result {
	results := make([]Result, len(planned.jobs))
	for i, j := range planned.jobs {
		results[i] = newResult(planned.dir, j.profile, j.wallet, OutcomeError, err)
	}
	return results
}

func closeCopies(copies *snapshot.Dir) {
	if err := copies.Close(); err != nil {
		log.Warnf("%v", err)
	}
}
