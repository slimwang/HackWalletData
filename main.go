package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/syndtr/goleveldb/leveldb"
	"golang.org/x/crypto/pbkdf2"
)

const metamaskExtensionID = "nkbihfbeogaeaoehlefnkodbefgpgknn"

type Vault struct {
	Data        string       `json:"data"`
	Iv          string       `json:"iv"`
	Salt        string       `json:"salt"`
	KeyMetadata *KeyMetadata `json:"keyMetadata,omitempty"`
}

type KeyMetadata struct {
	Algorithm string    `json:"algorithm"`
	Params    KeyParams `json:"params"`
}

type KeyParams struct {
	Iterations int `json:"iterations"`
}

type KeyringControllerValue struct {
	Vault string `json:"vault"`
}

type ExtractedRecord struct {
	Key     string `json:"key"`
	Browser string `json:"browser,omitempty"`
	Profile string `json:"profile,omitempty"`
	Path    string `json:"path,omitempty"`
	Vault   Vault  `json:"vault"`
}

type RecordSummary struct {
	Browser string `json:"browser,omitempty"`
	Profile string `json:"profile,omitempty"`
	Path    string `json:"path,omitempty"`
}

type DecryptionResult struct {
	Password  string `json:"password,omitempty"`
	Mnemonic  string `json:"mnemonic,omitempty"`
	Plaintext string `json:"plaintext,omitempty"`
}

type OutputRecord struct {
	Browser   string `json:"browser,omitempty"`
	Profile   string `json:"profile,omitempty"`
	Path      string `json:"path,omitempty"`
	Password  string `json:"password,omitempty"`
	Mnemonic  string `json:"mnemonic,omitempty"`
	Plaintext string `json:"plaintext,omitempty"`
}

type BrowserProfile struct {
	Browser string
	Profile string
	Path    string
}

type VaultEntry struct {
	Type string `json:"type"`
	Data struct {
		Mnemonic interface{} `json:"mnemonic"`
	} `json:"data"`
}

func main() {
	var ldbDir string
	var vaultPath string
	var password string
	var outputPath string

	flag.StringVar(&ldbDir, "ldb", "", "MetaMask LevelDB directory")
	flag.StringVar(&ldbDir, "l", "", "MetaMask LevelDB directory")
	flag.StringVar(&vaultPath, "vault", "", "vault JSON file")
	flag.StringVar(&vaultPath, "v", "", "vault JSON file")
	flag.StringVar(&password, "password", "", "vault password")
	flag.StringVar(&password, "p", "", "vault password")
	flag.StringVar(&outputPath, "o", "", "write extracted vaults to a JSON file")
	flag.StringVar(&outputPath, "output", "", "write extracted vaults to a JSON file")
	flag.Parse()

	switch {
	case ldbDir != "":
		records, err := extractVaultsFromDB(ldbDir, BrowserProfile{
			Browser: "manual",
			Profile: filepath.Base(filepath.Dir(ldbDir)),
			Path:    ldbDir,
		})
		if err != nil {
			exitWithError(err)
		}
		handleExtractedRecords(records, outputPath, password)
		return

	case vaultPath != "":
		if password == "" {
			exitWithError(fmt.Errorf("`-p` / `--password` is required when using `-v` / `--vault`"))
		}

		vaults, err := readVaults(vaultPath)
		if err != nil {
			exitWithError(err)
		}

		decrypted, ok := decryptVaults(password, vaults)
		if !ok {
			exitWithError(fmt.Errorf("password did not decrypt any vault"))
		}

		printJSON(decrypted)
		return
	}

	profiles, err := findMetaMaskProfiles()
	if err != nil {
		exitWithError(err)
	}

	if len(profiles) == 0 {
		exitWithError(fmt.Errorf("no MetaMask extension directory found"))
	}

	records, err := extractVaultsFromProfiles(profiles)
	if err != nil {
		exitWithError(err)
	}

	handleExtractedRecords(records, outputPath, password)
}

func handleExtractedRecords(records []ExtractedRecord, outputPath, password string) {
	if len(records) == 0 {
		exitWithError(fmt.Errorf("no vault found"))
	}

	if password != "" {
		decrypted, ok := decryptOutputRecords(password, records)
		if !ok {
			exitWithError(fmt.Errorf("password did not decrypt any extracted vault"))
		}

		if outputPath != "" {
			if err := writeJSON(outputPath, decrypted); err != nil {
				exitWithError(err)
			}
			fmt.Fprintf(os.Stdout, "wrote %d record(s) to %s\n", len(decrypted), outputPath)
			return
		}

		printJSON(decrypted)
		return
	}

	if outputPath != "" {
		if err := writeJSON(outputPath, summarizeRecords(records)); err != nil {
			exitWithError(err)
		}
		fmt.Fprintf(os.Stdout, "wrote %d record(s) to %s\n", len(records), outputPath)
	} else {
		printJSON(summarizeRecords(records))
	}
}

func extractVaultsFromProfiles(profiles []BrowserProfile) ([]ExtractedRecord, error) {
	var records []ExtractedRecord
	for _, profile := range profiles {
		found, err := extractVaultsFromDB(profile.Path, profile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] failed to extract from %s (%s/%s): %v\n",
				profile.Path, profile.Browser, profile.Profile, err)
			continue
		}
		records = append(records, found...)
	}
	return records, nil
}

func extractVaultsFromDB(ldbDir string, profile BrowserProfile) ([]ExtractedRecord, error) {
	if err := validateVaultDir(ldbDir); err != nil {
		return nil, err
	}

	db, err := leveldb.OpenFile(ldbDir, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to open LevelDB at %s: %w", ldbDir, err)
	}
	defer db.Close()

	var records []ExtractedRecord
	iter := db.NewIterator(nil, nil)
	defer func() {
		iter.Release()
		if err := iter.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "[WARN] iterator error: %v\n", err)
		}
	}()

	for iter.Next() {
		record, ok := parseRecord(iter.Key(), iter.Value(), profile)
		if ok {
			records = append(records, record)
		}
	}

	if err := iter.Error(); err != nil {
		return nil, err
	}

	return records, nil
}

func validateVaultDir(ldbDir string) error {
	if ldbDir == "" {
		return fmt.Errorf("vault directory is required")
	}

	info, err := os.Stat(ldbDir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("invalid path %s: not exists or not a directory", ldbDir)
		}
		return err
	}

	if !info.IsDir() {
		return fmt.Errorf("invalid path %s: not exists or not a directory", ldbDir)
	}

	entries, err := os.ReadDir(ldbDir)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".ldb") {
			return nil
		}
	}

	return fmt.Errorf("no .ldb files found")
}

func parseRecord(key, value []byte, profile BrowserProfile) (ExtractedRecord, bool) {
	if string(key) != "KeyringController" {
		return ExtractedRecord{}, false
	}

	var outer KeyringControllerValue
	if err := json.Unmarshal(value, &outer); err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] json unmarshal outer failed: %v\n", err)
		return ExtractedRecord{}, false
	}

	if outer.Vault == "" {
		return ExtractedRecord{}, false
	}

	var vault Vault
	if err := json.Unmarshal([]byte(outer.Vault), &vault); err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] json unmarshal vault failed: %v\n", err)
		return ExtractedRecord{}, false
	}

	if vault.Data == "" || vault.Iv == "" || vault.Salt == "" {
		fmt.Fprintf(os.Stderr, "[DEBUG] incomplete vault fields\n")
		return ExtractedRecord{}, false
	}

	return ExtractedRecord{
		Key:     string(key),
		Browser: profile.Browser,
		Profile: profile.Profile,
		Path:    profile.Path,
		Vault:   vault,
	}, true
}

func findMetaMaskProfiles() ([]BrowserProfile, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	appData := os.Getenv("APPDATA")

	candidates := []struct {
		Browser string
		BaseDir string
	}{
		{Browser: "Chrome", BaseDir: filepath.Join(localAppData, "Google", "Chrome", "User Data")},
		{Browser: "Edge", BaseDir: filepath.Join(localAppData, "Microsoft", "Edge", "User Data")},
		{Browser: "Brave", BaseDir: filepath.Join(localAppData, "BraveSoftware", "Brave-Browser", "User Data")},
		{Browser: "Chromium", BaseDir: filepath.Join(localAppData, "Chromium", "User Data")},
		{Browser: "Opera", BaseDir: filepath.Join(appData, "Opera Software", "Opera Stable")},
		{Browser: "Opera GX", BaseDir: filepath.Join(appData, "Opera Software", "Opera GX Stable")},
	}

	seen := make(map[string]struct{})
	var profiles []BrowserProfile

	for _, candidate := range candidates {
		found, err := findProfilesUnderBase(candidate.Browser, candidate.BaseDir)
		if err != nil {
			continue
		}

		for _, profile := range found {
			key := strings.ToLower(profile.Path)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			profiles = append(profiles, profile)
		}
	}

	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Browser == profiles[j].Browser {
			return profiles[i].Profile < profiles[j].Profile
		}
		return profiles[i].Browser < profiles[j].Browser
	})

	return profiles, nil
}

func findProfilesUnderBase(browserName, baseDir string) ([]BrowserProfile, error) {
	info, err := os.Stat(baseDir)
	if err != nil || !info.IsDir() {
		return nil, err
	}

	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, err
	}

	var profiles []BrowserProfile

	if extensionDir := buildExtensionDir(baseDir); hasLDBFiles(extensionDir) {
		profiles = append(profiles, BrowserProfile{
			Browser: browserName,
			Profile: filepath.Base(baseDir),
			Path:    extensionDir,
		})
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !isBrowserProfileDir(name) {
			continue
		}

		profileDir := filepath.Join(baseDir, name)
		extensionDir := buildExtensionDir(profileDir)
		if !hasLDBFiles(extensionDir) {
			continue
		}

		profiles = append(profiles, BrowserProfile{
			Browser: browserName,
			Profile: name,
			Path:    extensionDir,
		})
	}

	return profiles, nil
}

func buildExtensionDir(profileDir string) string {
	return filepath.Join(profileDir, "Local Extension Settings", metamaskExtensionID)
}

func isBrowserProfileDir(name string) bool {
	return name == "Default" ||
		name == "Guest Profile" ||
		name == "System Profile" ||
		strings.HasPrefix(name, "Profile ")
}

func hasLDBFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}

	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".ldb") {
			return true
		}
	}

	return false
}

func readVaults(path string) ([]Vault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var vaults []Vault

	var vault Vault
	if err := json.Unmarshal(data, &vault); err == nil && vault.Data != "" {
		vaults = append(vaults, vault)
	}

	var wrapped []struct {
		Vault Vault `json:"vault"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil {
		for _, item := range wrapped {
			if item.Vault.Data != "" {
				vaults = append(vaults, item.Vault)
			}
		}
	}

	if len(vaults) == 0 {
		return nil, fmt.Errorf("no valid vault found")
	}

	return vaults, nil
}

func decryptOutputRecords(password string, records []ExtractedRecord) ([]OutputRecord, bool) {
	outputs := make([]OutputRecord, 0, len(records))
	for _, record := range records {
		ok, result := decryptVault(password, record.Vault)
		if !ok {
			continue
		}

		outputs = append(outputs, OutputRecord{
			Browser:   record.Browser,
			Profile:   record.Profile,
			Path:      record.Path,
			Password:  result.Password,
			Mnemonic:  result.Mnemonic,
			Plaintext: result.Plaintext,
		})
	}
	return outputs, len(outputs) > 0
}

func decryptVaults(password string, vaults []Vault) (DecryptionResult, bool) {
	for _, vault := range vaults {
		ok, result := decryptVault(password, vault)
		if ok {
			return result, true
		}
	}
	return DecryptionResult{}, false
}

func decryptVault(password string, vault Vault) (bool, DecryptionResult) {
	salt, err := base64.StdEncoding.DecodeString(vault.Salt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] salt decode failed: %v\n", err)
		return false, DecryptionResult{}
	}

	iterations := 10000
	if vault.KeyMetadata != nil && vault.KeyMetadata.Params.Iterations > 0 {
		iterations = vault.KeyMetadata.Params.Iterations
	}

	key := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)

	block, err := aes.NewCipher(key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] aes.NewCipher failed: %v\n", err)
		return false, DecryptionResult{}
	}

	iv, err := base64.StdEncoding.DecodeString(vault.Iv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] iv decode failed: %v\n", err)
		return false, DecryptionResult{}
	}

	data, err := base64.StdEncoding.DecodeString(vault.Data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] data decode failed: %v\n", err)
		return false, DecryptionResult{}
	}

	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] GCM init failed: %v\n", err)
		return false, DecryptionResult{}
	}

	plaintext, err := gcm.Open(nil, iv, data, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[DEBUG] decrypt failed (wrong password?): %v\n", err)
		return false, DecryptionResult{}
	}

	if mnemonic := extractMnemonic(plaintext); mnemonic != "" {
		return true, DecryptionResult{
			Password: password,
			Mnemonic: mnemonic,
		}
	}

	return true, DecryptionResult{
		Password:  password,
		Plaintext: string(plaintext),
	}
}

func extractMnemonic(plaintext []byte) string {
	var entries []VaultEntry
	if err := json.Unmarshal(plaintext, &entries); err == nil {
		for _, entry := range entries {
			if mnemonic, ok := entry.Data.Mnemonic.(string); ok && mnemonic != "" {
				return mnemonic
			}

			if values, ok := entry.Data.Mnemonic.([]interface{}); ok && len(values) > 0 {
				buf := make([]byte, len(values))
				for i, value := range values {
					number, ok := value.(float64)
					if !ok {
						return ""
					}
					buf[i] = byte(number)
				}
				return string(buf)
			}
		}
	}

	regex := regexp.MustCompile(`"mnemonic":"([^"]+)"`)
	matches := regex.FindStringSubmatch(string(plaintext))
	if len(matches) > 1 {
		return matches[1]
	}

	return ""
}

func writeJSON(path string, value interface{}) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}

func printJSON(value interface{}) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		exitWithError(err)
	}
	fmt.Println(string(data))
}

func summarizeRecords(records []ExtractedRecord) []RecordSummary {
	summaries := make([]RecordSummary, 0, len(records))
	for _, record := range records {
		summaries = append(summaries, RecordSummary{
			Browser: record.Browser,
			Profile: record.Profile,
			Path:    record.Path,
		})
	}
	return summaries
}

func exitWithError(err error) {
	fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	os.Exit(1)
}
