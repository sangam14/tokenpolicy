use std::sync::Arc;
use tp_tokenizer::{sha256_hex, ModelManifest, Tokenizer, TokenizerError, TueTokenAdapter};
use tuetoken_core::TueTokenizer;

const MINI_JSON: &[u8] =
    include_bytes!("../../tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json");
const MINI_MANIFEST: &str = include_str!("../../../models/manifests/mini_bpe_manifest.json");

#[test]
fn tuetoken_adapter_implements_tokenizer_trait() {
    let core = TueTokenizer::from_json_bytes(MINI_JSON).unwrap();
    let adapter = TueTokenAdapter::new("mini-bpe", core);
    let dyn_tok: &dyn Tokenizer = &adapter;
    assert_eq!(dyn_tok.name(), "mini-bpe");
    assert!(dyn_tok.vocab_size() >= 256);
    assert_eq!(
        dyn_tok.count_tokens("hello", false).unwrap(),
        dyn_tok.encode("hello", false).unwrap().len()
    );
    let (ids, offsets) = dyn_tok.encode_with_offsets("hello", false).unwrap();
    assert_eq!(ids.len(), offsets.len());
    assert_eq!(offsets, vec![(0, 5)]);
    assert_eq!(dyn_tok.vocab().len(), dyn_tok.vocab_size());

    let arc_tok: Arc<dyn Tokenizer> = Arc::new(TueTokenAdapter::new(
        "arc-bpe",
        TueTokenizer::from_json_bytes(MINI_JSON).unwrap(),
    ));
    assert_eq!(arc_tok.name(), "arc-bpe");
    assert_eq!(arc_tok.count_tokens("hello", false).unwrap(), 1);
}

#[test]
fn model_manifest_verifies_sha256_vocab_and_special_tokens() {
    let manifest: ModelManifest = serde_json::from_str(MINI_MANIFEST).unwrap();
    let core = TueTokenizer::from_json_bytes(MINI_JSON).unwrap();
    let adapter = TueTokenAdapter::new("mini-bpe", core);

    assert_eq!(sha256_hex(MINI_JSON), manifest.sha256.as_deref().unwrap());
    manifest
        .verify_bytes_and_tokenizer(MINI_JSON, &adapter)
        .unwrap();

    let mut bad = manifest.clone();
    bad.sha256 = Some("0000".into());
    let err = bad
        .verify_bytes_and_tokenizer(MINI_JSON, &adapter)
        .unwrap_err();
    assert!(matches!(err, TokenizerError::ManifestMismatch(_)));
}

#[test]
fn tokenizer_offsets_are_valid_utf8_spans_for_generated_unicode_inputs() {
    let adapter = TueTokenAdapter::new(
        "mini-bpe",
        TueTokenizer::from_json_bytes(MINI_JSON).unwrap(),
    );
    for text in [
        "",
        "hello",
        "é",
        "🙂",
        "e\u{301}",
        "漢字かな",
        "hello🙂世界",
    ] {
        let (ids, offsets) = adapter.encode_with_offsets(text, false).unwrap();
        assert_eq!(ids.len(), offsets.len(), "input: {text:?}");

        let mut previous_start = 0;
        for &(start, end) in &offsets {
            assert!(start <= end, "invalid span {start}..{end} for {text:?}");
            assert!(end <= text.len(), "span exceeds input for {text:?}");
            assert!(
                text.is_char_boundary(start),
                "start splits UTF-8 in {text:?}"
            );
            assert!(text.is_char_boundary(end), "end splits UTF-8 in {text:?}");
            assert!(
                start >= previous_start,
                "offsets are out of order for {text:?}"
            );
            previous_start = start;
        }
    }
}
