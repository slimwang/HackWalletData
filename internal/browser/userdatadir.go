package browser

// UserDataDir is one browser data directory found on this machine.
type UserDataDir struct {
	Browser  Browser
	Path     string
	Profiles []Profile
}

// Profile is one profile within a user data dir. Name is every vault's profile value and never a path.
type Profile struct {
	Name         string
	RelativePath string // slash-separated, relative to UserDataDir.Path
}
