use std::cmp::Ordering;

pub const COMPARATOR_NAME: &str = "idb_cmp1";

pub const OBJECT_STORE_DATA_INDEX_ID: u64 = 1;

const BLOB_ENTRY_INDEX_ID: u64 = 3;
const MINIMUM_INDEX_ID: u64 = 30;

const MAX_SIMPLE_GLOBAL_METADATA_TYPE: u8 = 7;
const SCOPES_PREFIX: u8 = 50;
const DATABASE_FREE_LIST: u8 = 100;
const DATABASE_NAME: u8 = 201;

const MAX_SIMPLE_DATABASE_METADATA_TYPE: u8 = 6;
const OBJECT_STORE_META_DATA: u8 = 50;
const INDEX_META_DATA: u8 = 100;
const OBJECT_STORE_FREE_LIST: u8 = 150;
const INDEX_FREE_LIST: u8 = 151;
const OBJECT_STORE_NAMES: u8 = 200;
const INDEX_NAMES: u8 = 201;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum KeyType {
    MinKey = 5,
    Number = 3,
    Date = 2,
    String = 1,
    Binary = 6,
    Array = 4,
    Null = 0,
}

impl KeyType {
    /// The IndexedDB sort rank, stated explicitly so it does not depend on the
    /// variant declaration order and is independent of the on-disk `byte`.
    const fn rank(self) -> u8 {
        match self {
            Self::MinKey => 0,
            Self::Number => 1,
            Self::Date => 2,
            Self::String => 3,
            Self::Binary => 4,
            Self::Array => 5,
            Self::Null => 6,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Null,
            1 => Self::String,
            2 => Self::Date,
            3 => Self::Number,
            4 => Self::Array,
            5 => Self::MinKey,
            6 => Self::Binary,
            _ => return None,
        })
    }

    const fn byte(self) -> u8 {
        self as u8
    }
}

impl Ord for KeyType {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for KeyType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

enum Kind {
    GlobalMetadata,
    DatabaseMetadata,
    EncodedKey,
    IndexData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyPrefix {
    pub database_id: u64,
    pub object_store_id: u64,
    pub index_id: u64,
}

impl KeyPrefix {
    pub fn decode(key: &[u8]) -> Option<(Self, &[u8])> {
        let (&header, rest) = key.split_first()?;
        let (database_id, rest) = take_little_endian(rest, usize::from(header >> 5) + 1)?;
        let (object_store_id, rest) = take_little_endian(rest, usize::from((header >> 2) & 7) + 1)?;
        let (index_id, rest) = take_little_endian(rest, usize::from(header & 3) + 1)?;
        let prefix = Self {
            database_id,
            object_store_id,
            index_id,
        };
        Some((prefix, rest))
    }

    fn kind(&self) -> Option<Kind> {
        if self.database_id == 0 {
            Some(Kind::GlobalMetadata)
        } else if self.object_store_id == 0 {
            Some(Kind::DatabaseMetadata)
        } else if (OBJECT_STORE_DATA_INDEX_ID..=BLOB_ENTRY_INDEX_ID).contains(&self.index_id) {
            Some(Kind::EncodedKey)
        } else if self.index_id >= MINIMUM_INDEX_ID {
            Some(Kind::IndexData)
        } else {
            None
        }
    }
}

pub fn string_key(value: &str) -> Vec<u8> {
    let units: Vec<u16> = value.encode_utf16().collect();
    let mut key = vec![KeyType::String.byte()];
    put_uvarint(&mut key, units.len() as u64);
    key.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
    key
}

pub fn array_key(elements: &[&[u8]]) -> Vec<u8> {
    let mut key = vec![KeyType::Array.byte()];
    put_uvarint(&mut key, elements.len() as u64);
    key.extend(elements.iter().copied().flatten());
    key
}

pub fn compare(a: &[u8], b: &[u8]) -> Ordering {
    compare_keys(a, b).unwrap_or(Ordering::Equal)
}

fn compare_keys(a: &[u8], b: &[u8]) -> Option<Ordering> {
    let (prefix_a, suffix_a) = KeyPrefix::decode(a)?;
    let (prefix_b, suffix_b) = KeyPrefix::decode(b)?;
    let ordering = prefix_a.cmp(&prefix_b);
    if ordering.is_ne() {
        return Some(ordering);
    }
    let kind = prefix_a.kind()?;
    if suffix_a.is_empty() || suffix_b.is_empty() {
        return None;
    }
    match kind {
        Kind::GlobalMetadata => compare_global_metadata(suffix_a, suffix_b),
        Kind::DatabaseMetadata => compare_database_metadata(suffix_a, suffix_b),
        Kind::EncodedKey => {
            compare_encoded_key(suffix_a, suffix_b).map(|(ordering, _, _)| ordering)
        }
        Kind::IndexData => compare_index_data(suffix_a, suffix_b),
    }
}

fn compare_global_metadata(a: &[u8], b: &[u8]) -> Option<Ordering> {
    let (&type_a, a) = a.split_first()?;
    let (&type_b, b) = b.split_first()?;
    if type_a != type_b {
        return Some(type_a.cmp(&type_b));
    }
    if type_a < MAX_SIMPLE_GLOBAL_METADATA_TYPE {
        return Some(Ordering::Equal);
    }
    match type_a {
        SCOPES_PREFIX => Some(a.cmp(b)),
        DATABASE_FREE_LIST => compare_varint_fields(a, b, 1, false),
        DATABASE_NAME => {
            let (ordering, a, b) = compare_length_prefixed(a, b, 2)?;
            if ordering.is_ne() {
                return Some(ordering);
            }
            compare_length_prefixed(a, b, 2).map(|(ordering, _, _)| ordering)
        }
        _ => None,
    }
}

fn compare_database_metadata(a: &[u8], b: &[u8]) -> Option<Ordering> {
    let (&type_a, a) = a.split_first()?;
    let (&type_b, b) = b.split_first()?;
    if type_a != type_b {
        return Some(type_a.cmp(&type_b));
    }
    if type_a < MAX_SIMPLE_DATABASE_METADATA_TYPE {
        return Some(Ordering::Equal);
    }
    match type_a {
        OBJECT_STORE_META_DATA => compare_varint_fields(a, b, 1, true),
        INDEX_META_DATA => compare_varint_fields(a, b, 2, true),
        OBJECT_STORE_FREE_LIST => compare_varint_fields(a, b, 1, false),
        INDEX_FREE_LIST => compare_varint_fields(a, b, 2, false),
        OBJECT_STORE_NAMES => compare_length_prefixed(a, b, 2).map(|(ordering, _, _)| ordering),
        INDEX_NAMES => {
            let (store_a, a) = take_uvarint(a)?;
            let (store_b, b) = take_uvarint(b)?;
            if store_a != store_b {
                return Some(store_a.cmp(&store_b));
            }
            compare_length_prefixed(a, b, 2).map(|(ordering, _, _)| ordering)
        }
        _ => None,
    }
}

fn compare_varint_fields(
    mut a: &[u8],
    mut b: &[u8],
    count: usize,
    trailing_byte: bool,
) -> Option<Ordering> {
    for _ in 0..count {
        let (value_a, rest_a) = take_uvarint(a)?;
        let (value_b, rest_b) = take_uvarint(b)?;
        if value_a != value_b {
            return Some(value_a.cmp(&value_b));
        }
        (a, b) = (rest_a, rest_b);
    }
    if trailing_byte {
        let (&value_a, _) = a.split_first()?;
        let (&value_b, _) = b.split_first()?;
        return Some(value_a.cmp(&value_b));
    }
    Some(Ordering::Equal)
}

fn compare_index_data(a: &[u8], b: &[u8]) -> Option<Ordering> {
    let (ordering, mut a, mut b) = compare_encoded_key(a, b)?;
    if ordering.is_ne() {
        return Some(ordering);
    }
    let mut sequence_a = 0;
    let mut sequence_b = 0;
    if !a.is_empty() {
        (sequence_a, a) = take_uvarint(a)?;
    }
    if !b.is_empty() {
        (sequence_b, b) = take_uvarint(b)?;
    }
    if a.is_empty() || b.is_empty() {
        return Some(a.len().cmp(&b.len()));
    }
    let (ordering, _, _) = compare_encoded_key(a, b)?;
    if ordering.is_ne() {
        return Some(ordering);
    }
    Some(sequence_a.cmp(&sequence_b))
}

fn compare_encoded_key<'a, 'b>(
    mut a: &'a [u8],
    mut b: &'b [u8],
) -> Option<(Ordering, &'a [u8], &'b [u8])> {
    let mut open_arrays: Vec<(u64, Ordering)> = Vec::new();
    loop {
        let (&byte_a, rest_a) = a.split_first()?;
        let (&byte_b, rest_b) = b.split_first()?;
        let (type_a, type_b) = (KeyType::from_byte(byte_a)?, KeyType::from_byte(byte_b)?);
        (a, b) = (rest_a, rest_b);
        let mut ordering = if type_a == type_b {
            match type_a {
                KeyType::Null | KeyType::MinKey => Ordering::Equal,
                KeyType::Array => {
                    let (count_a, rest_a) = take_uvarint(a)?;
                    let (count_b, rest_b) = take_uvarint(b)?;
                    (a, b) = (rest_a, rest_b);
                    let shared = count_a.min(count_b);
                    if shared > 0 {
                        open_arrays.push((shared, count_a.cmp(&count_b)));
                        continue;
                    }
                    count_a.cmp(&count_b)
                }
                KeyType::Binary | KeyType::String => {
                    let width = if type_a == KeyType::Binary { 1 } else { 2 };
                    let (ordering, rest_a, rest_b) = compare_length_prefixed(a, b, width)?;
                    (a, b) = (rest_a, rest_b);
                    ordering
                }
                KeyType::Date | KeyType::Number => {
                    let (value_a, rest_a) = a.split_first_chunk::<8>()?;
                    let (value_b, rest_b) = b.split_first_chunk::<8>()?;
                    (a, b) = (rest_a, rest_b);
                    compare_numbers(f64::from_le_bytes(*value_a), f64::from_le_bytes(*value_b))
                }
            }
        } else {
            type_a.cmp(&type_b)
        };
        loop {
            if ordering.is_ne() {
                return Some((ordering, a, b));
            }
            let Some((remaining, by_count)) = open_arrays.last_mut() else {
                return Some((Ordering::Equal, a, b));
            };
            *remaining -= 1;
            if *remaining > 0 {
                break;
            }
            ordering = *by_count;
            open_arrays.pop();
        }
    }
}

fn compare_numbers(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

fn compare_length_prefixed<'a, 'b>(
    a: &'a [u8],
    b: &'b [u8],
    width: usize,
) -> Option<(Ordering, &'a [u8], &'b [u8])> {
    let (run_a, a) = take_length_prefixed(a, width)?;
    let (run_b, b) = take_length_prefixed(b, width)?;
    Some((run_a.cmp(run_b), a, b))
}

fn take_length_prefixed(value: &[u8], width: usize) -> Option<(&[u8], &[u8])> {
    let (count, rest) = take_uvarint(value)?;
    let length = usize::try_from(count).ok()?.checked_mul(width)?;
    rest.split_at_checked(length)
}

fn take_little_endian(value: &[u8], width: usize) -> Option<(u64, &[u8])> {
    let (bytes, rest) = value.split_at_checked(width)?;
    let number = bytes
        .iter()
        .rev()
        .fold(0, |number, &byte| number << 8 | u64::from(byte));
    Some((number, rest))
}

pub fn take_uvarint(value: &[u8]) -> Option<(u64, &[u8])> {
    let mut number = 0;
    for (index, &byte) in value.iter().enumerate().take(10) {
        if byte < 0x80 {
            if index == 9 && byte > 1 {
                return None;
            }
            return Some((number | u64::from(byte) << (7 * index), &value[index + 1..]));
        }
        number |= u64::from(byte & 0x7f) << (7 * index);
    }
    None
}

fn put_uvarint(key: &mut Vec<u8>, mut number: u64) {
    while number >= 0x80 {
        key.push((number & 0x7f) as u8 | 0x80);
        number >>= 7;
    }
    key.push((number & 0x7f) as u8);
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{
        DATABASE_FREE_LIST, DATABASE_NAME, INDEX_FREE_LIST, INDEX_META_DATA, INDEX_NAMES,
        KeyPrefix, KeyType, MINIMUM_INDEX_ID, OBJECT_STORE_DATA_INDEX_ID, OBJECT_STORE_FREE_LIST,
        OBJECT_STORE_META_DATA, OBJECT_STORE_NAMES, SCOPES_PREFIX, array_key, compare, put_uvarint,
        string_key,
    };

    const DATA: u8 = 1;

    fn record_key(value: &str) -> Vec<u8> {
        prefixed(2, 12, DATA, &[&array_key(&[&string_key(value)])])
    }

    fn prefixed(database_id: u8, object_store_id: u8, index_id: u8, suffix: &[&[u8]]) -> Vec<u8> {
        let mut key = vec![0, database_id, object_store_id, index_id];
        key.extend(suffix.iter().copied().flatten());
        key
    }

    fn uvarint(number: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        put_uvarint(&mut bytes, number);
        bytes
    }

    fn float_key(key_type: KeyType, number: f64) -> Vec<u8> {
        let mut key = vec![key_type.byte()];
        key.extend(number.to_le_bytes());
        key
    }

    fn binary_key(value: &[u8]) -> Vec<u8> {
        let mut key = vec![KeyType::Binary.byte()];
        key.extend(uvarint(value.len() as u64));
        key.extend(value);
        key
    }

    fn metadata_string(value: &str) -> Vec<u8> {
        string_key(value).split_off(1)
    }

    fn assert_ascending(keys: &[Vec<u8>]) {
        for (i, earlier) in keys.iter().enumerate() {
            assert_eq!(
                compare(earlier, earlier),
                Ordering::Equal,
                "key {i} against itself"
            );
            for (j, later) in keys.iter().enumerate().skip(i + 1) {
                assert_eq!(
                    compare(earlier, later),
                    Ordering::Less,
                    "key {i} before key {j}"
                );
                assert_eq!(
                    compare(later, earlier),
                    Ordering::Greater,
                    "key {j} after key {i}"
                );
            }
        }
    }

    #[test]
    fn strings_order_by_value_not_length() {
        assert_eq!(compare(&record_key("aa"), &record_key("z")), Ordering::Less);
        assert_eq!(
            compare(&record_key("z"), &record_key("aa")),
            Ordering::Greater
        );
        assert_eq!(
            compare(&record_key("secrets-id"), &record_key("secrets-id")),
            Ordering::Equal
        );
    }

    #[test]
    fn a_key_prefix_decodes_its_ids() {
        let key = record_key("x");
        let (prefix, rest) = KeyPrefix::decode(&key).unwrap();
        let expected = KeyPrefix {
            database_id: 2,
            object_store_id: 12,
            index_id: OBJECT_STORE_DATA_INDEX_ID,
        };
        assert_eq!(prefix, expected);
        assert_eq!(rest, [4, 1, 1, 1, 0, b'x']);
        assert!(KeyPrefix::decode(&[]).is_none());
        assert!(
            KeyPrefix::decode(&[0xff]).is_none(),
            "a header promising more bytes than the key holds"
        );
    }

    #[test]
    fn string_keys_count_utf16_code_units() {
        assert_eq!(string_key("id"), [1, 2, 0, b'i', 0, b'd']);
        assert_eq!(
            string_key("\u{1F600}"),
            [1, 2, 0xd8, 0x3d, 0xde, 0x00],
            "a surrogate pair"
        );
    }

    #[test]
    fn record_keys_order_as_indexeddb_does() {
        let record = |key: Vec<u8>| prefixed(2, 12, DATA, &[&key]);
        let a = string_key("a");
        let number = float_key(KeyType::Number, 1.0);
        assert_ascending(&[
            record(vec![KeyType::MinKey.byte()]),
            record(float_key(KeyType::Number, -1.0)),
            record(float_key(KeyType::Number, 0.0)),
            record(float_key(KeyType::Number, 1.5)),
            record(float_key(KeyType::Date, 0.0)),
            record(float_key(KeyType::Date, 1e12)),
            record(string_key("")),
            record(string_key("aa")),
            record(string_key("b")),
            record(binary_key(&[])),
            record(binary_key(&[0])),
            record(binary_key(&[0, 1])),
            record(binary_key(&[1])),
            record(array_key(&[])),
            record(array_key(&[&a])),
            record(array_key(&[&a, &number])),
            record(array_key(&[&string_key("b")])),
            record(vec![KeyType::Null.byte()]),
        ]);
    }

    #[test]
    fn the_prefix_orders_first() {
        assert_ascending(&[
            prefixed(
                0,
                0,
                0,
                &[
                    &[DATABASE_NAME],
                    &metadata_string("z"),
                    &metadata_string("z"),
                ],
            ),
            prefixed(1, 0, 0, &[&[OBJECT_STORE_NAMES], &metadata_string("z")]),
            prefixed(1, 1, DATA, &[&string_key("z")]),
            prefixed(1, 1, DATA + 1, &[&string_key("a")]),
            prefixed(1, 2, DATA, &[&string_key("a")]),
            prefixed(2, 1, DATA, &[&string_key("a")]),
        ]);
    }

    #[test]
    fn global_metadata_orders_by_type_then_number_then_name() {
        let global = |suffix: &[&[u8]]| prefixed(0, 0, 0, suffix);
        assert_ascending(&[
            global(&[&[0]]),
            global(&[&[1]]),
            global(&[&[DATABASE_FREE_LIST], &uvarint(129)]),
            global(&[&[DATABASE_FREE_LIST], &uvarint(256)]),
            global(&[
                &[DATABASE_NAME],
                &metadata_string("https://ab"),
                &metadata_string("z"),
            ]),
            global(&[
                &[DATABASE_NAME],
                &metadata_string("https://b"),
                &metadata_string("a"),
            ]),
            global(&[
                &[DATABASE_NAME],
                &metadata_string("https://b"),
                &metadata_string("b"),
            ]),
        ]);
    }

    #[test]
    fn scopes_keys_order_by_their_bytes() {
        let scopes = |tail: &[u8]| {
            let mut suffix = vec![SCOPES_PREFIX];
            suffix.extend_from_slice(tail);
            prefixed(0, 0, 0, &[&suffix])
        };
        assert_ascending(&[scopes(&[1]), scopes(&[2]), scopes(&[2, 0])]);
    }

    #[test]
    fn database_metadata_orders_by_type_then_fields() {
        let database = |suffix: &[&[u8]]| prefixed(2, 0, 0, suffix);
        assert_ascending(&[
            database(&[&[0]]),
            database(&[&[OBJECT_STORE_META_DATA], &uvarint(129), &[0]]),
            database(&[&[OBJECT_STORE_META_DATA], &uvarint(129), &[1]]),
            database(&[&[OBJECT_STORE_META_DATA], &uvarint(256), &[0]]),
            database(&[&[INDEX_META_DATA], &uvarint(1), &uvarint(30), &[0]]),
            database(&[&[INDEX_META_DATA], &uvarint(1), &uvarint(31), &[0]]),
            database(&[&[INDEX_META_DATA], &uvarint(2), &uvarint(30), &[0]]),
            database(&[&[OBJECT_STORE_FREE_LIST], &uvarint(129)]),
            database(&[&[OBJECT_STORE_FREE_LIST], &uvarint(256)]),
            database(&[&[INDEX_FREE_LIST], &uvarint(1), &uvarint(30)]),
            database(&[&[INDEX_FREE_LIST], &uvarint(1), &uvarint(31)]),
            database(&[&[OBJECT_STORE_NAMES], &metadata_string("ab")]),
            database(&[&[OBJECT_STORE_NAMES], &metadata_string("b")]),
            database(&[&[INDEX_NAMES], &uvarint(1), &metadata_string("b")]),
            database(&[&[INDEX_NAMES], &uvarint(2), &metadata_string("a")]),
        ]);
    }

    #[test]
    fn index_entries_order_by_key_then_primary_key_then_sequence() {
        let index = u8::try_from(MINIMUM_INDEX_ID).unwrap();
        let entry = |indexed: &str, sequence: u64, primary: &str| {
            prefixed(
                2,
                12,
                index,
                &[
                    &string_key(indexed),
                    &uvarint(sequence),
                    &string_key(primary),
                ],
            )
        };
        assert_ascending(&[
            entry("a", 9, "a"),
            entry("a", 1, "b"),
            entry("a", 2, "b"),
            entry("b", 1, "a"),
        ]);
    }

    #[test]
    fn malformed_keys_compare_equal() {
        let number = KeyType::Number.byte();
        for (a, b) in [
            (vec![], prefixed(2, 12, DATA, &[&string_key("a")])),
            (vec![0xff], vec![0xff, 0]),
            (
                prefixed(2, 12, DATA, &[&[9]]),
                prefixed(2, 12, DATA, &[&[10]]),
            ),
            (
                prefixed(2, 12, DATA, &[&[number, 1, 2]]),
                prefixed(2, 12, DATA, &[&[number, 1, 3]]),
            ),
            (
                prefixed(0, 0, 0, &[&[DATABASE_FREE_LIST]]),
                prefixed(0, 0, 0, &[&[DATABASE_FREE_LIST, 1]]),
            ),
        ] {
            assert_eq!(compare(&a, &b), Ordering::Equal, "{a:x?} against {b:x?}");
            assert_eq!(compare(&b, &a), Ordering::Equal, "{b:x?} against {a:x?}");
        }
    }

    #[test]
    fn nan_numbers_compare_equal() {
        let record = |key: Vec<u8>| prefixed(2, 12, DATA, &[&key]);
        let nan = record(float_key(KeyType::Number, f64::NAN));
        let one = record(float_key(KeyType::Number, 1.0));
        assert_eq!(compare(&nan, &nan), Ordering::Equal);
        assert_eq!(compare(&nan, &one), Ordering::Equal);
        assert_eq!(compare(&one, &nan), Ordering::Equal);
    }

    #[test]
    fn deeply_nested_arrays_compare_without_recursion() {
        let nested = |innermost: u8| {
            let mut key = vec![0, 2, 12, DATA];
            key.extend([KeyType::Array.byte(), 1].repeat(100_000));
            key.extend([KeyType::Binary.byte(), 1, innermost]);
            key
        };
        assert_eq!(compare(&nested(1), &nested(2)), Ordering::Less);
        assert_eq!(compare(&nested(2), &nested(2)), Ordering::Equal);
    }

    #[test]
    fn array_keys_prefix_their_element_count() {
        assert_eq!(array_key(&[]), [4, 0]);
        let mut expected = vec![4, 2];
        expected.extend(string_key("a"));
        expected.extend(string_key("b"));
        assert_eq!(array_key(&[&string_key("a"), &string_key("b")]), expected);
    }
}
