package browser

// DiscoverOptions is everything discovery would otherwise read from the environment.
type DiscoverOptions struct {
	ProfilePath string // the -p value; "" when not given
}

// UserDataDirID is Browser.Name; its own type keeps it apart from that name.
type UserDataDirID string

// UserDataDir is one browser data directory found on this machine; ID also names its snapshot directory.
type UserDataDir struct {
	ID       UserDataDirID
	Browser  Browser
	Path     string
	Profiles []Profile
}

// Profile is one profile within a user data dir. Name is every vault's profile value and never a path.
type Profile struct {
	Name string
	Dir  string // slash-separated, relative to UserDataDir.Path
}
