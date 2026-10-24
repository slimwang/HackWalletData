package coinbase

import (
	"bytes"
	"encoding/binary"
	"math"
)

// indexedDBComparer implements the legacy idb_cmp1 ordering used by Chrome's
// IndexedDB LevelDB backing store. A correct ordering matters even for a full
// scan because LevelDB may merge records from several tables and log files.
type indexedDBComparer struct{}

func (indexedDBComparer) Compare(a, b []byte) int {
	prefixA, suffixA, okA := decodeKeyPrefix(a)
	prefixB, suffixB, okB := decodeKeyPrefix(b)
	if !okA || !okB {
		return bytes.Compare(a, b)
	}
	if result := compareUint64(prefixA.databaseID, prefixB.databaseID); result != 0 {
		return result
	}
	if result := compareUint64(prefixA.objectStoreID, prefixB.objectStoreID); result != 0 {
		return result
	}
	if result := compareUint64(prefixA.indexID, prefixB.indexID); result != 0 {
		return result
	}

	switch {
	case prefixA.databaseID == 0 && prefixA.objectStoreID == 0 && prefixA.indexID == 0:
		if result, ok := compareGlobalMetadata(suffixA, suffixB); ok {
			return result
		}
	case prefixA.databaseID > 0 && prefixA.objectStoreID == 0 && prefixA.indexID == 0:
		if result, ok := compareDatabaseMetadata(suffixA, suffixB); ok {
			return result
		}
	case prefixA.databaseID > 0 && prefixA.objectStoreID > 0 && prefixA.indexID >= 1 && prefixA.indexID <= 3:
		if result, _, _, ok := compareEncodedIDBKey(suffixA, suffixB); ok {
			return result
		}
	case prefixA.databaseID > 0 && prefixA.objectStoreID > 0 && prefixA.indexID >= 30:
		if result, ok := compareIndexData(suffixA, suffixB); ok {
			return result
		}
	}
	return bytes.Compare(suffixA, suffixB)
}

func (indexedDBComparer) Name() string { return "idb_cmp1" }

func (indexedDBComparer) Separator(_, _, _ []byte) []byte { return nil }

func (indexedDBComparer) Successor(_, _ []byte) []byte { return nil }

type keyPrefix struct {
	databaseID    uint64
	objectStoreID uint64
	indexID       uint64
}

func decodeKeyPrefix(key []byte) (keyPrefix, []byte, bool) {
	if len(key) == 0 {
		return keyPrefix{}, nil, false
	}
	header := key[0]
	databaseBytes := int(header>>5) + 1
	objectStoreBytes := int((header>>2)&7) + 1
	indexBytes := int(header&3) + 1
	prefixBytes := 1 + databaseBytes + objectStoreBytes + indexBytes
	if prefixBytes > len(key) {
		return keyPrefix{}, nil, false
	}
	offset := 1
	databaseID := decodeLittleEndian(key[offset : offset+databaseBytes])
	offset += databaseBytes
	objectStoreID := decodeLittleEndian(key[offset : offset+objectStoreBytes])
	offset += objectStoreBytes
	indexID := decodeLittleEndian(key[offset : offset+indexBytes])
	return keyPrefix{databaseID: databaseID, objectStoreID: objectStoreID, indexID: indexID}, key[prefixBytes:], true
}

func decodeLittleEndian(value []byte) uint64 {
	var result uint64
	for i, item := range value {
		result |= uint64(item) << (8 * i)
	}
	return result
}

func compareGlobalMetadata(a, b []byte) (int, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, false
	}
	if typeA != typeB {
		return int(typeA) - int(typeB), true
	}
	switch typeA {
	case 100: // obsolete database free-list entry
		idA, restA, okA := takeUvarint(restA)
		idB, restB, okB := takeUvarint(restB)
		if !okA || !okB || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return compareUint64(idA, idB), true
	case 201: // origin + database name
		result, restA, restB, ok := compareEncodedString(restA, restB)
		if !ok || result != 0 {
			return result, ok
		}
		result, restA, restB, ok = compareEncodedString(restA, restB)
		if !ok || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return result, true
	default:
		return bytes.Compare(restA, restB), true
	}
}

func compareDatabaseMetadata(a, b []byte) (int, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, false
	}
	if typeA != typeB {
		return int(typeA) - int(typeB), true
	}
	switch typeA {
	case 50: // object-store metadata: store id + metadata type
		return compareVarintFields(restA, restB, 1, true)
	case 100: // index metadata: store id + index id + metadata type
		return compareVarintFields(restA, restB, 2, true)
	case 150: // obsolete object-store free-list entry
		return compareVarintFields(restA, restB, 1, false)
	case 151: // obsolete index free-list entry
		return compareVarintFields(restA, restB, 2, false)
	case 200: // object-store name
		result, restA, restB, ok := compareEncodedString(restA, restB)
		return requireConsumed(result, restA, restB, ok)
	case 201: // store id + index name
		storeA, restA, okA := takeUvarint(restA)
		storeB, restB, okB := takeUvarint(restB)
		if !okA || !okB {
			return 0, false
		}
		if result := compareUint64(storeA, storeB); result != 0 {
			return result, true
		}
		result, restA, restB, ok := compareEncodedString(restA, restB)
		return requireConsumed(result, restA, restB, ok)
	default:
		return bytes.Compare(restA, restB), true
	}
}

func compareVarintFields(a, b []byte, count int, trailingByte bool) (int, bool) {
	for range count {
		valueA, restA, okA := takeUvarint(a)
		valueB, restB, okB := takeUvarint(b)
		if !okA || !okB {
			return 0, false
		}
		a, b = restA, restB
		if result := compareUint64(valueA, valueB); result != 0 {
			return result, true
		}
	}
	if trailingByte {
		valueA, restA, okA := takeByte(a)
		valueB, restB, okB := takeByte(b)
		if !okA || !okB || len(restA) != 0 || len(restB) != 0 {
			return 0, false
		}
		return int(valueA) - int(valueB), true
	}
	if len(a) != 0 || len(b) != 0 {
		return 0, false
	}
	return 0, true
}

func compareIndexData(a, b []byte) (int, bool) {
	result, restA, restB, ok := compareEncodedIDBKey(a, b)
	if !ok || result != 0 {
		return result, ok
	}
	sequenceA, nextA, hasSequenceA := takeUvarint(restA)
	sequenceB, nextB, hasSequenceB := takeUvarint(restB)
	if !hasSequenceA || !hasSequenceB {
		return compareInt(len(restA), len(restB)), true
	}
	restA, restB = nextA, nextB
	if len(restA) == 0 || len(restB) == 0 {
		return compareInt(len(restA), len(restB)), true
	}
	result, _, _, ok = compareEncodedIDBKey(restA, restB)
	if !ok || result != 0 {
		return result, ok
	}
	return compareUint64(sequenceA, sequenceB), true
}

func compareEncodedIDBKey(a, b []byte) (int, []byte, []byte, bool) {
	typeA, restA, okA := takeByte(a)
	typeB, restB, okB := takeByte(b)
	if !okA || !okB {
		return 0, nil, nil, false
	}
	rankA, okA := idbTypeRank(typeA)
	rankB, okB := idbTypeRank(typeB)
	if !okA || !okB {
		return 0, nil, nil, false
	}
	if rankA != rankB {
		return compareInt(rankA, rankB), restA, restB, true
	}
	switch typeA {
	case 0, 5: // null/min sentinel keys have no payload
		return 0, restA, restB, true
	case 4: // array
		countA, restA, okA := takeUvarint(restA)
		countB, restB, okB := takeUvarint(restB)
		if !okA || !okB {
			return 0, nil, nil, false
		}
		shared := min(countB, countA)
		for range shared {
			result, nextA, nextB, ok := compareEncodedIDBKey(restA, restB)
			if !ok || result != 0 {
				return result, nextA, nextB, ok
			}
			restA, restB = nextA, nextB
		}
		return compareUint64(countA, countB), restA, restB, true
	case 6: // binary
		return compareLengthPrefixedBytes(restA, restB, 1)
	case 1: // UTF-16BE string
		return compareLengthPrefixedBytes(restA, restB, 2)
	case 2, 3: // date/number, host-endian IEEE754 in the legacy format
		if len(restA) < 8 || len(restB) < 8 {
			return 0, nil, nil, false
		}
		valueA := math.Float64frombits(binary.LittleEndian.Uint64(restA[:8]))
		valueB := math.Float64frombits(binary.LittleEndian.Uint64(restB[:8]))
		return compareFloat64(valueA, valueB), restA[8:], restB[8:], true
	default:
		return 0, nil, nil, false
	}
}

func idbTypeRank(value byte) (int, bool) {
	switch value {
	case 5: // minimum sentinel
		return -1, true
	case 3: // number
		return 0, true
	case 2: // date
		return 1, true
	case 1: // string
		return 2, true
	case 6: // binary
		return 3, true
	case 4: // array
		return 4, true
	case 0: // null/invalid sentinel
		return 5, true
	default:
		return 0, false
	}
}

func compareEncodedString(a, b []byte) (int, []byte, []byte, bool) {
	return compareLengthPrefixedBytes(a, b, 2)
}

func compareLengthPrefixedBytes(a, b []byte, width int) (int, []byte, []byte, bool) {
	bytesA, restA, okA := takeLengthPrefixedRun(a, width)
	bytesB, restB, okB := takeLengthPrefixedRun(b, width)
	if !okA || !okB {
		return 0, nil, nil, false
	}
	return bytes.Compare(restA[:bytesA], restB[:bytesB]), restA[bytesA:], restB[bytesB:], true
}

// takeLengthPrefixedRun reads an element count and converts it to a byte run,
// rejecting any count that does not fit in the bytes that follow it.
//
//nolint:gosec // G115: capacity is a non-negative int, and count is compared against it before the conversion.
func takeLengthPrefixedRun(value []byte, width int) (int, []byte, bool) {
	count, rest, ok := takeUvarint(value)
	if !ok {
		return 0, nil, false
	}
	capacity := len(rest) / width
	if count > uint64(capacity) {
		return 0, nil, false
	}
	return int(count) * width, rest, true
}

func takeByte(value []byte) (byte, []byte, bool) {
	if len(value) == 0 {
		return 0, nil, false
	}
	return value[0], value[1:], true
}

func takeUvarint(value []byte) (uint64, []byte, bool) {
	result, size := binary.Uvarint(value)
	if size <= 0 {
		return 0, nil, false
	}
	return result, value[size:], true
}

func requireConsumed(result int, restA, restB []byte, ok bool) (int, bool) {
	if !ok || len(restA) != 0 || len(restB) != 0 {
		return 0, false
	}
	return result, true
}

func compareUint64(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func compareFloat64(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
