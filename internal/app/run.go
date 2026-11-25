package app

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/bundle"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/snapshot"
	"github.com/slimwang/hackwalletdata/internal/vault"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// runExtractions plans one user data dir right before its storage is copied, then extracts each wallet from the copy.
// It returns what was never extracted before what was; its error means ctx stopped the run.
func runExtractions(ctx context.Context, dir browser.UserDataDir, wallets []wallet.Wallet) ([]Result, []bundle.Record, error) {
	extractions, results := planExtractions(dir, wallets)
	if len(extractions) == 0 {
		return results, nil, nil
	}
	log.Infof("Extracting %s...", dir.Browser.DisplayName)
	relativePaths := make([]string, len(extractions))
	for i, extraction := range extractions {
		relativePaths[i] = extraction.StorageRelativePath
	}
	dirSnapshot, err := snapshot.Capture(ctx, dir.Path, relativePaths)
	if err != nil {
		if ctx.Err() != nil {
			return results, nil, err
		}
		return append(results, errorResults(dir, extractions, err)...), nil, nil
	}
	defer closeSnapshot(dirSnapshot)

	var records []bundle.Record
	for _, extraction := range extractions {
		if err := ctx.Err(); err != nil {
			return results, records, fmt.Errorf("run stopped: %w", err)
		}
		result, extracted := runExtraction(dir, dirSnapshot, extraction)
		results = append(results, result)
		records = append(records, extracted...)
	}
	return results, records, nil
}

// runExtraction reads one wallet's captured storage; storage gone since planning is absent, as a missing extension is.
func runExtraction(dir browser.UserDataDir, dirSnapshot *snapshot.Snapshot, extraction plannedExtraction) (Result, []bundle.Record) {
	storageCopyPath, err := dirSnapshot.Path(extraction.StorageRelativePath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return newResult(dir, extraction, OutcomeAbsent, nil), nil
	case err != nil:
		return newResult(dir, extraction, OutcomeError, fmt.Errorf("copy storage: %w", err)), nil
	}
	vaults, skipped, err := readVaults(dir, storageCopyPath, extraction.Wallet)
	var records []bundle.Record
	if err == nil {
		records, err = newRecords(dir, extraction, vaults)
	}
	outcome, err := extractionOutcome(len(records), skipped, err)
	log.Debugf("%s/%s: %s, %d vault(s), %d skipped", extraction.Profile.Name, extraction.Wallet.Name, outcome, len(records), len(skipped))
	result := newResult(dir, extraction, outcome, err)
	result.Vaults, result.Skipped = len(records), skipped
	return result, records
}

// readVaults opens the storage copy the way its browser base keeps it, then lets the wallet extract its raw vaults.
func readVaults(
	dir browser.UserDataDir, storageCopyPath string, extracting wallet.Wallet,
) (vaults []jsontext.Value, skipped []error, err error) {
	db, err := openStorage(dir, storageCopyPath, extracting.Storage)
	if err != nil {
		return nil, nil, fmt.Errorf("open storage copy: %w", err)
	}
	defer db.Close()
	return extracting.Extract(db)
}

// newRecords keeps one record per distinct vault, as an extension can hold the same vault under two keys.
func newRecords(dir browser.UserDataDir, extraction plannedExtraction, vaults []jsontext.Value) ([]bundle.Record, error) {
	var records []bundle.Record
	for _, raw := range vaults {
		record, err := bundle.NewRecord(bundle.Record{
			Wallet: extraction.Wallet.Name, Browser: dir.Browser.Name, Profile: extraction.Profile.Name,
			Format: extraction.Wallet.Format, RawVault: raw,
		})
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(records, func(kept bundle.Record) bool { return kept.ID == record.ID }) {
			log.Debugf("%s/%s: %s is held twice; keeping one", extraction.Profile.Name, extraction.Wallet.Name, record.ID)
			continue
		}
		records = append(records, record)
	}
	return records, nil
}

// extractionOutcome reads storage without a vault as absent, skipped entries alone as an error, and skipped entries
// beside vaults as partial. It returns the error the result keeps.
func extractionOutcome(vaults int, skipped []error, err error) (Outcome, error) {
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

func errorResults(dir browser.UserDataDir, extractions []plannedExtraction, err error) []Result {
	results := make([]Result, len(extractions))
	for i, extraction := range extractions {
		results[i] = newResult(dir, extraction, OutcomeError, err)
	}
	return results
}

func closeSnapshot(dirSnapshot *snapshot.Snapshot) {
	if err := dirSnapshot.Close(); err != nil {
		log.Warnf("%v", err)
	}
}
