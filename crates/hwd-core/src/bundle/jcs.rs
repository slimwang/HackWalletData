pub(crate) fn canonical(value: &serde_json::Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(value)
        .expect("a parsed JSON value always has an RFC 8785 form")
}
