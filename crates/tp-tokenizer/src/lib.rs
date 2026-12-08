use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

/// `(start, end)` UTF-8 byte offset span in input text.
/// Spans may overlap when multiple token IDs represent bytes within one scalar.
pub type ByteOffset = (usize, usize);
/// Token IDs paired with their corresponding UTF-8 byte offsets.
pub type EncodedOffsets = (Vec<u32>, Vec<ByteOffset>);

#[derive(Debug, Error)]
pub enum TokenizerError {
    #[error("tokenizer error: {0}")]
    Backend(String),
    #[error("invalid token id: {0}")]
    InvalidTokenId(u32),
    #[error("manifest verification failed: {0}")]
    ManifestMismatch(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Model manifest describing expected tokenizer metadata and SHA-256 digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModelManifest {
    pub name: String,
    pub vocab_size: usize,
    #[serde(default)]
    pub model_type: Option<String>,
    #[serde(default)]
    pub pre_tokenizer: Option<String>,
    #[serde(default)]
    pub special_tokens: Vec<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub fixture_path: Option<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

impl ModelManifest {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, TokenizerError> {
        let s = std::fs::read_to_string(path)?;
        serde_json::from_str(&s).map_err(|e| TokenizerError::ManifestMismatch(e.to_string()))
    }

    pub fn verify_bytes_and_tokenizer(
        &self,
        raw_bytes: &[u8],
        tokenizer: &dyn Tokenizer,
    ) -> Result<(), TokenizerError> {
        if let Some(ref expected) = self.sha256 {
            let actual = sha256_hex(raw_bytes);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(TokenizerError::ManifestMismatch(format!(
                    "sha256 mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        if tokenizer.vocab_size() != self.vocab_size {
            return Err(TokenizerError::ManifestMismatch(format!(
                "vocab_size mismatch: expected {}, got {}",
                self.vocab_size,
                tokenizer.vocab_size()
            )));
        }
        let actual_specials = tokenizer.special_tokens();
        for expected_tok in &self.special_tokens {
            if !actual_specials.iter().any(|s| s == expected_tok) {
                return Err(TokenizerError::ManifestMismatch(format!(
                    "missing expected special token {expected_tok:?}"
                )));
            }
        }
        Ok(())
    }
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

impl<T: Tokenizer + ?Sized> Tokenizer for Arc<T> {
    fn name(&self) -> &str {
        (**self).name()
    }
    fn vocab_size(&self) -> usize {
        (**self).vocab_size()
    }
    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError> {
        (**self).encode(text, add_special_tokens)
    }
    fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        (**self).encode_with_offsets(text, add_special_tokens)
    }
    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError> {
        (**self).decode(ids, skip_special_tokens)
    }
    fn count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TokenizerError> {
        (**self).count_tokens(text, add_special_tokens)
    }
    fn id_to_token(&self, id: u32) -> Option<&str> {
        (**self).id_to_token(id)
    }
    fn token_to_id(&self, token: &str) -> Option<u32> {
        (**self).token_to_id(token)
    }
    fn vocab(&self) -> Vec<(u32, &str)> {
        (**self).vocab()
    }
    fn special_tokens(&self) -> &[String] {
        (**self).special_tokens()
    }
    fn is_special_token(&self, id: u32) -> bool {
        (**self).is_special_token(id)
    }
}

impl<T: Tokenizer + ?Sized> Tokenizer for Box<T> {
    fn name(&self) -> &str {
        (**self).name()
    }
    fn vocab_size(&self) -> usize {
        (**self).vocab_size()
    }
    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError> {
        (**self).encode(text, add_special_tokens)
    }
    fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        (**self).encode_with_offsets(text, add_special_tokens)
    }
    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError> {
        (**self).decode(ids, skip_special_tokens)
    }
    fn count_tokens(&self, text: &str, add_special_tokens: bool) -> Result<usize, TokenizerError> {
        (**self).count_tokens(text, add_special_tokens)
    }
    fn id_to_token(&self, id: u32) -> Option<&str> {
        (**self).id_to_token(id)
    }
    fn token_to_id(&self, token: &str) -> Option<u32> {
        (**self).token_to_id(token)
    }
    fn vocab(&self) -> Vec<(u32, &str)> {
        (**self).vocab()
    }
    fn special_tokens(&self) -> &[String] {
        (**self).special_tokens()
    }
    fn is_special_token(&self, id: u32) -> bool {
        (**self).is_special_token(id)
    }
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
