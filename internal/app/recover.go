package app

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/slimwang/HackWalletData/internal/bundle"
	"github.com/slimwang/HackWalletData/internal/recovery"
	"github.com/slimwang/HackWalletData/internal/wallet"
	"github.com/slimwang/HackWalletData/internal/wallet/binance"
	"github.com/slimwang/HackWalletData/internal/wallet/coinbase"
	"github.com/slimwang/HackWalletData/internal/wallet/metamask"
	"github.com/slimwang/HackWalletData/internal/wallet/okx"
	"github.com/slimwang/HackWalletData/internal/wallet/phantom"
	"github.com/slimwang/HackWalletData/internal/wallet/trust"
)

type recoveredVault struct {
	VaultID   string   `json:"vault_id"`
	Wallet    string   `json:"wallet"`
	Browser   string   `json:"browser"`
	Profile   string   `json:"profile"`
	Password  string   `json:"password,omitempty"`
	Mnemonics []string `json:"mnemonics"`
}

func runRecover(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	flags := newFlagSet("recover", stderr, func() {
		fmt.Fprintln(stderr, "Usage: HackWalletData recover [--password value | --password-file path] [-o result] <Vaults.hwd>")
	})
	var password, passwordFile, output string
	flags.StringVar(&password, "p", "", "wallet password")
	flags.StringVar(&password, "password", "", "wallet password")
	flags.StringVar(&passwordFile, "password-file", "", "file containing one password per line")
	flags.StringVar(&output, "o", "", "write recovered mnemonics to a file")
	flags.StringVar(&output, "output", "", "write recovered mnemonics to a file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}
	if password != "" && passwordFile != "" {
		fmt.Fprintln(stderr, "[ERROR] --password and --password-file are mutually exclusive")
		return 2
	}
	loaded, err := bundle.Read(flags.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	candidates, err := recovery.ReadCandidates(password, passwordFile, stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	outcome := recovery.Run(loaded.Vaults, candidates, attemptRecovery)
	reportRecoveryFailures(outcome.Failures, stderr)
	if len(outcome.Matches) == 0 {
		fmt.Fprintln(stderr, "[ERROR] no mnemonic was recovered")
		return 1
	}
	if code := writeRecoveryResults(outcome.Matches, passwordFile != "", output, stdout, stderr); code != 0 {
		return code
	}
	if len(outcome.Failures) > 0 {
		return 3
	}
	return 0
}

func reportRecoveryFailures(failures []recovery.Failure, stderr io.Writer) {
	for _, failure := range failures {
		if unsupported, ok := errors.AsType[*wallet.UnsupportedAuthenticationError](failure.Err); ok {
			fmt.Fprintf(stderr, "[WARN] %s/%s recovery was skipped: %v\n", failure.Record.Wallet, failure.Record.ID, unsupported)
			continue
		}
		fmt.Fprintf(stderr, "[WARN] %s/%s was not recovered: %v\n", failure.Record.Wallet, failure.Record.ID, failure.Err)
	}
}

func writeRecoveryResults(matches []recovery.Match, includePassword bool, output string, stdout, stderr io.Writer) int {
	results := make([]recoveredVault, 0, len(matches))
	for _, match := range matches {
		item := recoveredVault{
			VaultID: match.Record.ID, Wallet: match.Record.Wallet, Browser: match.Record.Browser,
			Profile: match.Record.Profile, Mnemonics: match.Mnemonics,
		}
		if includePassword {
			item.Password = match.Password
		}
		results = append(results, item)
	}
	// Password is populated only in --password-file mode, where reporting which
	// candidate matched is the documented result contract.
	//nolint:gosec // G117: the matched password is intended output here, not a leak.
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	data = append(data, '\n')
	if output == "" {
		fmt.Fprint(stdout, string(data))
		return 0
	}
	if err := bundle.WriteFile(output, data); err != nil {
		fmt.Fprintf(stderr, "[ERROR] %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote %d recovered vault(s) to %s\n", len(results), output)
	return 0
}

func attemptRecovery(record wallet.VaultRecord, password string) ([]string, error) {
	switch record.Wallet {
	case binance.Name:
		return recoverBinance(record, password)
	case coinbase.Name:
		return recoverCoinbase(record, password)
	case metamask.Name:
		return recoverMetamask(record, password)
	case okx.Name:
		return recoverOkx(record, password)
	case phantom.Name:
		return recoverPhantom(record, password)
	case trust.Name:
		return recoverTrust(record, password)
	default:
		return nil, fmt.Errorf("wallet %q is not supported by this build", record.Wallet)
	}
}

// rejectMismatch maps a wallet's wrong-password error onto the shared candidate-rejected signal.
func rejectMismatch(err, mismatch error) error {
	if errors.Is(err, mismatch) {
		return recovery.ErrCandidateRejected
	}
	return err
}

func recoverBinance(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := binance.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := binance.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, binance.ErrPasswordMismatch)
	}
	return binance.Recover(decrypted)
}

func recoverCoinbase(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := coinbase.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := coinbase.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, coinbase.ErrPasswordMismatch)
	}
	return coinbase.Recover(decrypted)
}

func recoverMetamask(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := metamask.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := metamask.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, metamask.ErrPasswordMismatch)
	}
	return metamask.Recover(decrypted)
}

func recoverOkx(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := okx.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := okx.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, okx.ErrPasswordMismatch)
	}
	return okx.Recover(decrypted)
}

func recoverPhantom(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := phantom.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := phantom.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, phantom.ErrPasswordMismatch)
	}
	return phantom.Recover(decrypted)
}

func recoverTrust(record wallet.VaultRecord, password string) ([]string, error) {
	parsed, err := trust.Parse(record.RawVault)
	if err != nil {
		return nil, err
	}
	decrypted, err := trust.Decrypt(parsed, password)
	if err != nil {
		return nil, rejectMismatch(err, trust.ErrPasswordMismatch)
	}
	return trust.Recover(decrypted)
}
