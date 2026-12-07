# Tokenizer Offsets & Vocabulary APIs (Short Design)

**Date:** 2026-12-08
**Status:** Approved

- **Intent:** Expose byte-offset spans during encoding and full vocabulary inspection APIs across `tuetoken-core`, `tokenpolicy`'s `Tokenizer` trait, and `tokenpolicy inspect`.
- **Approach:** Add methods directly to `TueTokenizer` and `Tokenizer` (with non-breaking defaults on `Tokenizer`) rather than splitting out a separate `OffsetTokenizer` subtrait.
- **`tuetoken-core` (`TueTokenizer`):**
  - `encode_with_offsets(&self, text: &str, add_special_tokens: bool) -> Result<(Vec<u32>, Vec<(usize, usize)>), TueTokenError>`
  - `iter_vocab(&self) -> impl Iterator<Item = (u32, &str)> + '_`
  - `token_bytes(&self, id: u32) -> Option<&[u8]>`
- **`tokenpolicy` (`Tokenizer`, `TueTokenAdapter`, `inspect` CLI):**
  - `Tokenizer::encode_with_offsets(&self, text: &str, add_special_tokens: bool) -> Result<(Vec<u32>, Vec<(usize, usize)>), TokenizerError>` (default unsupported error; implemented in `TueTokenAdapter`)
  - `Tokenizer::vocab(&self) -> Vec<(u32, &str)>` (default empty; implemented in `TueTokenAdapter`)
  - `tokenpolicy inspect` outputs `start` and `end` byte offsets for each token.
