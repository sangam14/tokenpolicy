use thiserror::Error;

/// `(start, end)` UTF-8 byte offset span in input text.
pub type ByteOffset = (usize, usize);
/// Token IDs paired with their corresponding UTF-8 byte offsets.
pub type EncodedOffsets = (Vec<u32>, Vec<ByteOffset>);

#[derive(Debug, Error)]
pub enum TokenizerError {
    #[error("tokenizer error: {0}")]
    Backend(String),
    #[error("invalid token id: {0}")]
    InvalidTokenId(u32),
}

/// Backend-agnostic tokenizer interface for `tokenpolicy`.
pub trait Tokenizer: Send + Sync {
    fn name(&self) -> &str;
    fn vocab_size(&self) -> usize;
    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError>;
    fn encode_with_offsets(
        &self,
        _text: &str,
        _add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        Err(TokenizerError::Backend(
            "offsets not supported by this tokenizer".into(),
        ))
    }
    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError>;
    fn count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TokenizerError> {
        Ok(self.encode(text, add_special_tokens)?.len())
    }
    fn id_to_token(&self, id: u32) -> Option<&str>;
    fn token_to_id(&self, token: &str) -> Option<u32>;
    fn vocab(&self) -> Vec<(u32, &str)> {
        Vec::new()
    }
    fn special_tokens(&self) -> &[String];
    fn is_special_token(&self, id: u32) -> bool;
}

#[cfg(feature = "tuetoken")]
pub struct TueTokenAdapter {
    name: String,
    inner: tuetoken_core::TueTokenizer,
}

#[cfg(feature = "tuetoken")]
impl TueTokenAdapter {
    pub fn new(name: impl Into<String>, inner: tuetoken_core::TueTokenizer) -> Self {
        Self {
            name: name.into(),
            inner,
        }
    }

    pub fn inner(&self) -> &tuetoken_core::TueTokenizer {
        &self.inner
    }
}

#[cfg(feature = "tuetoken")]
impl Tokenizer for TueTokenAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn vocab_size(&self) -> usize {
        self.inner.vocab_size()
    }

    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError> {
        self.inner
            .encode(text, add_special_tokens)
            .map_err(|e| TokenizerError::Backend(e.to_string()))
    }

    fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        self.inner
            .encode_with_offsets(text, add_special_tokens)
            .map_err(|e| TokenizerError::Backend(e.to_string()))
    }

    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError> {
        self.inner
            .decode(ids, skip_special_tokens)
            .map_err(|e| match e {
                tuetoken_core::TueTokenError::InvalidTokenId(id) => {
                    TokenizerError::InvalidTokenId(id)
                }
                other => TokenizerError::Backend(other.to_string()),
            })
    }

    fn count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TokenizerError> {
        self.inner
            .count_tokens(text, add_special_tokens)
            .map_err(|e| TokenizerError::Backend(e.to_string()))
    }

    fn id_to_token(&self, id: u32) -> Option<&str> {
        self.inner.id_to_token(id)
    }

    fn token_to_id(&self, token: &str) -> Option<u32> {
        self.inner.token_to_id(token)
    }

    fn vocab(&self) -> Vec<(u32, &str)> {
        self.inner.iter_vocab().collect()
    }

    fn special_tokens(&self) -> &[String] {
        self.inner.special_tokens()
    }

    fn is_special_token(&self, id: u32) -> bool {
        self.inner.is_special_token(id)
    }
}
