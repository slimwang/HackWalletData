package browser

var browsers = []Browser{
	{
		Name: "chrome", DisplayName: "Chrome", Base: Chromium,
		Darwin:  Platform{UserDataDirRelativePath: "Google/Chrome"},
		Linux:   Platform{UserDataDirRelativePath: "google-chrome"},
		Windows: Platform{UserDataDirRelativePath: "Google/Chrome/User Data"},
	},
}
