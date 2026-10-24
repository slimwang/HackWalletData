package types

// StorageKind is the browser storage backend an extension keeps its Vault in.
type StorageKind string

const (
	LocalExtensionSettings StorageKind = "local-extension-settings"
	IndexedDB              StorageKind = "indexeddb"
)
