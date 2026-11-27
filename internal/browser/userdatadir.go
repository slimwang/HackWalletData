package browser

type UserDataDir struct {
	Browser  Browser
	Path     string
	Profiles []Profile
}

type Profile struct {
	Name         string
	RelativePath string
}
