// Package app runs the pipelines behind the commands. Archive discovers each selected browser's user data dir,
// plans one extraction per profile and wallet, captures the planned storage, extracts its vaults, and writes the
// bundle; Inspect and Restore then read that bundle offline.
package app
