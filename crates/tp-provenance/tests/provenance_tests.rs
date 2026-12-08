use tp_provenance::{ProvenanceMap, TrustLevel};
use tp_tokenizer::{Tokenizer, TokenizerError};

struct OffsetMockTok;
impl Tokenizer for OffsetMockTok {
    fn name(&self) -> &str {
        "offset-mock"
    }
    fn vocab_size(&self) -> usize {
        256
    }
    fn encode(&self, text: &str, _add: bool) -> Result<Vec<u32>, TokenizerError> {
        Ok(text.bytes().map(|b| b as u32).collect())
    }
    fn encode_with_offsets(
        &self,
        text: &str,
        _add: bool,
    ) -> Result<(Vec<u32>, Vec<(usize, usize)>), TokenizerError> {
        let ids = text.bytes().map(|b| b as u32).collect();
        let offs = (0..text.len()).map(|i| (i, i + 1)).collect();
        Ok((ids, offs))
    }
    fn decode(&self, _ids: &[u32], _skip: bool) -> Result<String, TokenizerError> {
        Ok(String::new())
    }
    fn id_to_token(&self, _id: u32) -> Option<&str> {
        None
    }
    fn token_to_id(&self, _tok: &str) -> Option<u32> {
        None
    }
    fn special_tokens(&self) -> &[String] {
        &[]
    }
    fn is_special_token(&self, _id: u32) -> bool {
        false
    }
}

#[test]
fn trust_ordering_and_token_provenance_mapping() {
    assert!(TrustLevel::System.is_at_least(TrustLevel::User));
    assert!(!TrustLevel::ToolOutput.is_at_least(TrustLevel::User));

    let mut map = ProvenanceMap::new();
    map.push(0, 4, TrustLevel::System, "sys");
    map.push(4, 9, TrustLevel::User, "usr");

    assert_eq!(map.trust_for_range(0, 4), Some(TrustLevel::System));
    assert_eq!(map.trust_for_range(2, 6), Some(TrustLevel::User)); // lowest trust wins on overlap
    assert!(!map.crosses_trust_boundary(0, 4));
    assert!(map.crosses_trust_boundary(2, 6));

    let toks = map
        .token_trusts(&OffsetMockTok, "sys:hello", false)
        .unwrap();
    assert_eq!(toks.len(), 9);
    assert_eq!(toks[0].1, Some(TrustLevel::System));
    assert_eq!(toks[5].1, Some(TrustLevel::User));
}

#[test]
fn remapping_unicode_edits_keeps_trust_ranges_on_character_boundaries() {
    for removed in ["é", "🙂", "e\u{301}"] {
        for replacement in ["", "x", "界🙂"] {
            let prefix = "system:";
            let suffix = " user";
            let input = format!("{prefix}{removed}{suffix}");
            let output = format!("{prefix}{replacement}{suffix}");
            let edit_start = prefix.len();
            let edit_end = edit_start + removed.len();
            let mut map = ProvenanceMap::new();
            map.push(0, edit_start, TrustLevel::System, "system");
            map.push(edit_end, input.len(), TrustLevel::User, "user");

            map.remap_after_edits(&[(
                edit_start,
                edit_end,
                edit_start,
                edit_start + replacement.len(),
            )]);

            let user = map
                .spans()
                .iter()
                .find(|span| span.trust == TrustLevel::User)
                .unwrap();
            assert_eq!(&output[user.start..user.end], suffix);
            assert!(output.is_char_boundary(user.start));
            assert!(output.is_char_boundary(user.end));
        }
    }
}
