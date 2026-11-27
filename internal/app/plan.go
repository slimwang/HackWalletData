package app

import (
	"github.com/slimwang/hackwalletdata/internal/browser"
	"github.com/slimwang/hackwalletdata/internal/log"
	"github.com/slimwang/hackwalletdata/internal/wallet"
)

type plannedExtraction struct {
	Profile             browser.Profile
	Wallet              wallet.Wallet
	StorageRelativePath string
}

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
