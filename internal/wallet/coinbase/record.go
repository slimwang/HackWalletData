package coinbase

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/slimwang/hackwalletdata/internal/indexeddb"
)

const secretsRecordName = "secrets-id"

// valuePropertyMarker precedes the secrets JSON in the record's V8 serialization: the string "value" as a
// one-byte property name, whose varint length follows it.
var valuePropertyMarker = []byte{'"', 5, 'v', 'a', 'l', 'u', 'e', '"'}

// IndexedDB key types, from Chrome's content/browser/indexed_db key encoding.
const (
	idbStringKey = 1
	idbArrayKey  = 4
)

// isSecretsRecordKey matches the object-store record keyed ["secrets-id"], in any database and object store.
func isSecretsRecordKey(key []byte) bool {
	prefix, encoded, ok := indexeddb.DecodeKeyPrefix(key)
	if !ok || prefix.DatabaseID == 0 || prefix.ObjectStoreID == 0 || prefix.IndexID != 1 {
		return false
	}
	if len(encoded) < 3 || encoded[0] != idbArrayKey {
		return false
	}
	count, countBytes := binary.Uvarint(encoded[1:])
	if countBytes <= 0 || count != 1 {
		return false
	}
	encoded = encoded[1+countBytes:]
	if len(encoded) < 2 || encoded[0] != idbStringKey {
		return false
	}
	codeUnits, lengthBytes := binary.Uvarint(encoded[1:])
	if lengthBytes <= 0 || codeUnits != uint64(len(secretsRecordName)) {
		return false
	}
	return bytes.Equal(encoded[1+lengthBytes:], utf16BE(secretsRecordName))
}

// secretsJSON finds the first length-prefixed JSON object after a value marker in a V8-serialized record.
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
	return nil, errors.New("IndexedDB record holds no supported secrets value")
}

// utf16BE encodes an ASCII string as IndexedDB stores string keys: big-endian UTF-16 code units.
func utf16BE(value string) []byte {
	encoded := make([]byte, 0, len(value)*2)
	for _, character := range []byte(value) {
		encoded = append(encoded, 0, character)
	}
	return encoded
}
