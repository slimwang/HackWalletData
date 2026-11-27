package browser

type StorageKind int

const (
	LocalExtensionSettings StorageKind = iota + 1
	IndexedDB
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
