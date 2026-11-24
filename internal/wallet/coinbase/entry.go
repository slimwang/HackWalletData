package coinbase

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/slimwang/hackwalletdata/internal/indexeddb"
)

const secretsKeyName = "secrets-id"

// secretsIDBKey is the encoded IndexedDB key ["secrets-id"] that Coinbase keeps its secrets under.
var secretsIDBKey = indexeddb.ArrayKey(indexeddb.StringKey(secretsKeyName))

// valuePropertyMarker precedes the secrets JSON in the entry's V8 serialization: the string "value" as a
// one-byte property name, whose varint length follows it.
var valuePropertyMarker = []byte{'"', 5, 'v', 'a', 'l', 'u', 'e', '"'}

// isSecretsEntryKey matches the entry that holds the object-store record keyed ["secrets-id"], in any database and
// object store.
func isSecretsEntryKey(key []byte) bool {
	prefix, encoded, ok := indexeddb.DecodeKeyPrefix(key)
	return ok && prefix.DatabaseID != 0 && prefix.ObjectStoreID != 0 &&
		prefix.IndexID == indexeddb.ObjectStoreDataIndexID && bytes.Equal(encoded, secretsIDBKey)
}

// secretsJSON finds the first length-prefixed JSON object after a value marker in a V8-serialized value.
func secretsJSON(value []byte) (json.RawMessage, error) {
	searchAt := 0
	for searchAt < len(value) {
		index := bytes.Index(value[searchAt:], valuePropertyMarker)
		if index < 0 {
			break
		}
		lengthAt := searchAt + index + len(valuePropertyMarker)
		length, size := binary.Uvarint(value[lengthAt:])
		remaining := len(value) - (lengthAt + size)
		//nolint:gosec // G115: remaining is guarded non-negative, and length is compared against it before the conversion.
		if size > 0 && remaining >= 0 && length <= uint64(remaining) {
			candidate := value[lengthAt+size : lengthAt+size+int(length)]
			var object map[string]json.RawMessage
			if json.Unmarshal(candidate, &object) == nil && len(object) > 0 {
				return bytes.Clone(candidate), nil
			}
		}
		searchAt = lengthAt
	}
	return nil, errors.New("IndexedDB entry holds no supported secrets value")
}
