use tuetoken_core::{TueTokenError, TueTokenizer};

const MINI_JSON: &[u8] = include_bytes!("fixtures/mini_bpe_tokenizer.json");

#[test]
fn loads_and_roundtrips_ordinary_and_special_tokens() {
    let tok = TueTokenizer::from_json_bytes(MINI_JSON).expect("load mini tokenizer");
    assert!(tok.vocab_size() >= 256);
    assert!(tok.special_tokens().iter().any(|s| s == "<|endoftext|>"));

    let ids = tok.encode_ordinary("hello").expect("encode");
    assert!(!ids.is_empty());
    let decoded = tok.decode(&ids, true).expect("decode");
    assert_eq!(decoded, "hello");

    let special_id = tok.token_to_id("<|endoftext|>").expect("special id");
    assert!(tok.is_special_token(special_id));
    assert_eq!(tok.id_to_token(special_id), Some("<|endoftext|>"));
}

#[test]
fn invalid_json_returns_error_without_panic() {
    let err = TueTokenizer::from_json_bytes(b"{not valid json").unwrap_err();
    assert!(matches!(err, TueTokenError::InvalidTokenizer(_)));
}

#[test]
fn rejects_incomplete_byte_vocab() {
    let incomplete = br#"{
        "model": { "type": "BPE", "vocab": { "a": 0 }, "merges": [] }
    }"#;
    let err = TueTokenizer::from_json_bytes(incomplete).unwrap_err();
    assert!(matches!(err, TueTokenError::InvalidTokenizer(_)));
}

#[test]
fn rejects_huge_sparse_token_id() {
    let sparse = br#"{
        "model": { "type": "BPE", "vocab": { "a": 4294967295 }, "merges": [] }
    }"#;
    let err = TueTokenizer::from_json_bytes(sparse).unwrap_err();
    assert!(matches!(err, TueTokenError::InvalidTokenizer(_)));
}

#[test]
fn ignores_empty_added_token_content() {
    let mut doc: serde_json::Value = serde_json::from_slice(MINI_JSON).unwrap();
    doc["added_tokens"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": 261,
            "content": "",
            "special": true
        }));
    let bytes = serde_json::to_vec(&doc).unwrap();
    let tok = TueTokenizer::from_json_bytes(&bytes).unwrap();
    assert_eq!(tok.encode("hello", true).unwrap(), tok.encode_ordinary("hello").unwrap());
}

#[test]
fn handles_rank_inverted_merges_over_64_bytes() {
    let mut doc: serde_json::Value = serde_json::from_slice(MINI_JSON).unwrap();
    // Add rank-inverted merges: rank 4 merges ("a","b")->"ab", rank 5 merges ("c","d")->"cd",
    // rank 6 merges ("ab","cd")->"abcd" (valid), plus a rank inversion where ("e","f")->"ef"
    // is rank 7 after ("ef","g")->"efg" at rank 6.
    let vocab = doc["model"]["vocab"].as_object_mut().unwrap();
    vocab.insert("efg".into(), serde_json::json!(261));
    vocab.insert("ef".into(), serde_json::json!(262));
    let merges = doc["model"]["merges"].as_array_mut().unwrap();
    merges.push(serde_json::json!(["ef", "g"]));
    merges.push(serde_json::json!(["e", "f"]));
    let bytes = serde_json::to_vec(&doc).unwrap();
    let tok = TueTokenizer::from_json_bytes(&bytes).unwrap();
    let long = "efg".repeat(30); // 90 bytes > 64
    let ids = tok.encode_ordinary(&long).unwrap();
    let efg_id = tok.token_to_id("efg").unwrap();
    assert_eq!(ids, vec![efg_id; 30]);
}
