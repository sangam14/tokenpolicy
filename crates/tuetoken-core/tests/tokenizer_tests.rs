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
    assert_eq!(
        tok.encode("hello", true).unwrap(),
        tok.encode_ordinary("hello").unwrap()
    );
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

#[test]
fn encode_with_offsets_tracks_exact_byte_spans_and_special_tokens() {
    let tok = TueTokenizer::from_json_bytes(MINI_JSON).unwrap();
    let text = "hello <|endoftext|>!";
    let (ids, offsets) = tok.encode_with_offsets(text, true).unwrap();
    assert_eq!(ids.len(), offsets.len());
    assert_eq!(ids, tok.encode(text, true).unwrap());
    for (id, (start, end)) in ids.iter().zip(offsets.iter()) {
        let slice = &text[*start..*end];
        if tok.is_special_token(*id) {
            assert_eq!(slice, "<|endoftext|>");
        } else {
            assert_eq!(slice.as_bytes(), tok.token_bytes(*id).unwrap());
        }
    }
}

#[test]
fn iter_vocab_and_token_bytes_expose_vocabulary() {
    let tok = TueTokenizer::from_json_bytes(MINI_JSON).unwrap();
    let entries: Vec<(u32, &str)> = tok.iter_vocab().collect();
    assert_eq!(entries.len(), tok.vocab_size());
    let special_id = tok.token_to_id("<|endoftext|>").unwrap();
    assert!(entries.contains(&(special_id, "<|endoftext|>")));
    assert_eq!(
        tok.token_bytes(special_id),
        Some(b"<|endoftext|>".as_slice())
    );
    assert_eq!(tok.token_bytes(u32::MAX), None);
}

#[test]
fn supports_sentencepiece_byte_fallback_and_metaspace() {
    let mut vocab = serde_json::Map::new();
    for b in 0u8..=255 {
        vocab.insert(format!("<0x{b:02X}>"), serde_json::json!(b));
    }
    vocab.insert("▁".into(), serde_json::json!(256));
    vocab.insert("h".into(), serde_json::json!(257));
    vocab.insert("i".into(), serde_json::json!(258));
    vocab.insert("▁hi".into(), serde_json::json!(259));
    vocab.insert("▁h".into(), serde_json::json!(261));

    let doc = serde_json::json!({
        "version": "1.0",
        "added_tokens": [
            { "id": 260, "content": "<s>", "special": true }
        ],
        "normalizer": {
            "type": "Sequence",
            "normalizers": [
                { "type": "Prepend", "prepend": "▁" },
                { "type": "Replace", "pattern": { "String": " " }, "content": "▁" }
            ]
        },
        "pre_tokenizer": null,
        "decoder": {
            "type": "Sequence",
            "decoders": [
                { "type": "Replace", "pattern": { "String": "▁" }, "content": " " },
                { "type": "ByteFallback" },
                { "type": "Strip", "content": " ", "start": 1, "stop": 0 }
            ]
        },
        "model": {
            "type": "BPE",
            "byte_fallback": true,
            "vocab": vocab,
            "merges": [
                ["▁", "h"],
                ["▁h", "i"]
            ]
        }
    });

    let bytes = serde_json::to_vec(&doc).unwrap();
    let tok = TueTokenizer::from_json_bytes(&bytes).unwrap();
    let ids = tok.encode("hi!", false).unwrap();
    assert_eq!(ids, vec![259, 33]);
    let decoded = tok.decode(&ids, true).unwrap();
    assert_eq!(decoded, "hi!");
}
