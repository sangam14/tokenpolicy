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
