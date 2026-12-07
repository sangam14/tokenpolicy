use tokenpolicy::tokenizer::{Tokenizer, TueTokenAdapter};
use tuetoken_core::TueTokenizer;

const MINI_JSON: &[u8] = include_bytes!("../../tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json");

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
}
