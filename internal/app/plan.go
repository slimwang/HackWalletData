package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

// plannedExtraction is one selected wallet's storage in one profile, found before anything is copied.
type plannedExtraction struct {
	Profile             browser.Profile
	Wallet              wallet.Wallet
	StorageRelativePath string // slash-separated, relative to the user data dir
}

// planExtractions only stats each selected wallet's storage, so it opens nothing. It returns the extractions to run, in
// output order, and a Result for each selected wallet that will not be extracted.
func planExtractions(dir browser.UserDataDir, wallets []wallet.Wallet) (extractions []plannedExtraction, skipped []Result) {
	for _, profile := range dir.Profiles {
		for _, selected := range wallets {
			relativePath, present, err := locateStorage(dir, profile, selected)
			extraction := plannedExtraction{Profile: profile, Wallet: selected, StorageRelativePath: relativePath}
			switch {
			case err != nil:
				skipped = append(skipped, newResult(dir, extraction, OutcomeError, err))
			case !present:
				skipped = append(skipped, newResult(dir, extraction, OutcomeAbsent, nil))
			default:
				log.Debugf("%s/%s: storage at %s", profile.Name, selected.Name, relativePath)
				extractions = append(extractions, extraction)
			}
		}
	}
	return extractions, skipped
}
