package browser

// browsers is in discovery order; other Chromium browsers join only after passing the real-browser matrix.
var browsers = []Browser{
	{
		Name: "chrome", DisplayName: "Chrome", Base: Chromium,
		Darwin:  Platform{UserDataDir: "Google/Chrome"},
		Linux:   Platform{UserDataDir: "google-chrome"},
		Windows: Platform{UserDataDir: "Google/Chrome/User Data"},
	},
}
