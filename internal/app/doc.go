// Package app runs the commands. Each has a Validate function, which turns its flags into options, and one function
// named for it, which returns what the command did; cmd prints that and picks the exit code. Archive discovers each
// selected browser's user data dir, then plans, captures, and extracts one dir at a time and writes the bundle;
// Inspect and Restore read that bundle offline.
package app
