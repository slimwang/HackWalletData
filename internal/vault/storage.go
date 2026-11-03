package vault

// StorageKind is the browser storage backend an extension keeps its vault in.
type StorageKind int

const (
	LocalExtensionSettings StorageKind = iota + 1 // chrome.storage.local: a plain LevelDB
	IndexedDB                                     // a LevelDB ordered by Chrome's IndexedDB comparer
)

func (k StorageKind) String() string {
	switch k {
	case LocalExtensionSettings:
		return "local-extension-settings"
	case IndexedDB:
		return "indexeddb"
	default:
		return "unset"
	}
}
