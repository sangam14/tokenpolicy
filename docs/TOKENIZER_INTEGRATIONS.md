# Third-Party Tokenizer Integrations

`tp-tokenizer` defines a backend-neutral `Tokenizer` trait. A backend adapter
must preserve IDs, decoding behavior, special-token semantics, and byte offsets
for the exact tokenizer model used downstream. Implementations should verify
that returned offset ranges are ordered, within the input, and on UTF-8
boundaries before relying on them for provenance.

## vLLM and Transformers with tuetoken

The upstream Python package supplies the inference-side plugin and patch.
Install it in the environment where your inference process runs. TokenPolicy
uses its Rust tokenizer to evaluate policy in a separate step. See the
[upstream tuetoken integration](https://github.com/tuetoken-org/tuetoken#vllm--transformers-zero-code-change-integration).

### vLLM

Stock vLLM discovers the `tuetoken` entry point in `vllm.general_plugins` at
startup. Install the package, then use either the named tokenizer mode or the
environment variable for the process-wide Hugging Face tokenizer patch.

```bash
python -m pip install 'tuetoken>=0.1.12'

# Select the plugin for this server.
vllm serve Qwen/Qwen3-8B --tokenizer-mode tuetoken

# Alternatively, patch Hugging Face tokenizer calls throughout the server process.
VLLM_USE_TUETOKEN=1 vllm serve Qwen/Qwen3-8B
```

If your server filters plugins with `VLLM_PLUGINS`, include `tuetoken` in the
list. See the [vLLM plugin documentation](https://docs.vllm.ai/en/latest/design/plugin_system/).

### Hugging Face Transformers

Install `tuetoken` with its optional tokenizer dependencies. Call
`patch_transformers()` once during startup before loading a tokenizer.
Existing `AutoTokenizer` calls then use tuetoken for supported models.

```bash
python -m pip install 'tuetoken[auto]>=0.1.12' transformers
```

```python
from tuetoken import patch_transformers

patch_transformers()

from transformers import AutoTokenizer

tokenizer = AutoTokenizer.from_pretrained("Qwen/Qwen3-8B")
token_ids = tokenizer.encode("Hello from TokenPolicy")
```

### Drop-in `AutoTokenizer`

For a direct import, install `tuetoken[auto]` and use
`tuetoken.AutoTokenizer`. Its Hugging Face-compatible API includes encoding,
decoding, padded and truncated batches, and chat templates. For compatible
models, compare it with `transformers.AutoTokenizer` using the same tokenizer
files, model revision, and options. See the
[upstream AutoTokenizer documentation](https://github.com/tuetoken-org/tuetoken#drop-in-autotokenizer).

```python
from tuetoken import AutoTokenizer

tokenizer = AutoTokenizer.from_pretrained("Qwen/Qwen3-8B")

text = "Hello from TokenPolicy"
token_ids = tokenizer.encode(text)
decoded = tokenizer.decode(token_ids, skip_special_tokens=True)

batch = tokenizer(
    [text, "こんにちは"],
    padding=True,
    truncation=True,
    max_length=128,
    return_tensors="np",
)

chat = tokenizer.apply_chat_template(
    [{"role": "user", "content": text}],
    tokenize=True,
    add_generation_prompt=True,
    return_dict=True,
)
```

### Use with the TokenPolicy gateway

Use the same model revision and tokenizer assets in TokenPolicy and the
inference service. Verify the tokenizer manifest and compare token IDs for
representative prompts, including special tokens and multilingual text. Have the
application enforce the decision from `POST /v1/evaluate` before calling the
inference backend. If it forwards `rendered_prompt`, use an endpoint that accepts
an already formatted prompt so the chat template is applied once.

## CLI workflows with a real model

The CLI accepts a `tokenizer.json` file or a local snapshot directory containing
that file. This walkthrough uses Qwen3-8B at a pinned revision and downloads
only its tokenizer. The CLI evaluates and inspects text without loading model
weights. Install the [Hugging Face CLI](https://huggingface.co/docs/huggingface_hub/en/guides/cli)
to run the download. See the [Qwen3-8B snapshot](https://huggingface.co/Qwen/Qwen3-8B/tree/b968826d9c46dd6066d109eabc6255188de91218).

### Pin the tokenizer before deployment

```bash
model_id="Qwen/Qwen3-8B"
model_revision="b968826d9c46dd6066d109eabc6255188de91218"
model_dir="$(mktemp -d)"
manifest="$model_dir/tokenpolicy-manifest.json"

hf download "$model_id" tokenizer.json \
  --revision "$model_revision" --local-dir "$model_dir"

cargo run --locked -p tp-cli -- manifest \
  --tokenizer "$model_dir" --name "$model_id@$model_revision" --out "$manifest"
```

The manifest records the digest of `tokenizer.json`, the vocabulary size, and
the tokenizer's special tokens. Generate it from a trusted snapshot and
distribute the reviewed manifest with your policy. `--out` refuses to replace
an existing file, so a model update can produce a separate manifest for review.

### Check the token budget of a multilingual support prompt

```bash
printf '%s' '注文番号を確認してください。' > "$model_dir/support-prompt.txt"

cargo run --locked -p tp-cli -- check \
  --tokenizer "$model_dir" --manifest "$manifest" \
  --policy policies/structural/default.yaml \
  --file "$model_dir/support-prompt.txt" --json
```

The bundled structural policy applies a 4,096-token budget and blocks
restricted special tokens. This example returns `allow` with a `token_count` of
8 for the evaluated text. For model context budgeting, also account
for the system prompt, chat template, conversation history, and output
allowance in the inference application. The CLI exits `1` for a blocked prompt
and `2` for an input, configuration, or tokenizer error.

### Inspect and round-trip token IDs

Inspect the model's token IDs, vocabulary pieces, and UTF-8 byte spans.
Then decode the IDs with the same tokenizer. The following IDs correspond to
`Hello from TokenPolicy` for the pinned Qwen3-8B revision.

```bash
cargo run --locked -p tp-cli -- inspect \
  --tokenizer "$model_dir" --manifest "$manifest" \
  --input 'Hello from TokenPolicy' --ir --json

printf '%s\n' '[9707,504,9660,13825]' | cargo run --locked -p tp-cli -- decode \
  --tokenizer "$model_dir" --manifest "$manifest"
```

`decode` also accepts space-separated token IDs as positional arguments and
has a `--skip-special-tokens` option. It writes the decoded text without adding
a trailing newline. Inspect surfaces are vocabulary pieces and can differ
from the decoded text. Several tokens can share a byte span when a Unicode
character is split into multiple tokens.

### Compile a policy for the model's special tokens

Use the same snapshot and manifest to include the model's restricted special
tokens in the policy program.

```bash
cargo run --locked -p tp-cli -- compile \
  --tokenizer "$model_dir" --manifest "$manifest" \
  --policy policies/structural/default.yaml \
  --out "$model_dir/structural-policy.json"
```

For an HTTPS gateway that uses this tokenizer, pass the snapshot and manifest
to `serve` and follow the [gateway setup](../README.md#cli-usage-tokenpolicy).

## Hugging Face `tokenizers`

The [`tokenizers`](https://crates.io/crates/tokenizers) crate can load a
serialized `tokenizer.json` and returns IDs, token strings, and byte offsets.
The adapter below keeps the vocabulary because `tp-tokenizer` returns borrowed
token strings from `id_to_token`.

Add these dependencies in an application crate:

```toml
tp-tokenizer = { path = "../crates/tp-tokenizer", default-features = false }
tokenizers = "0.22"
```

```rust
use std::collections::{HashMap, HashSet};
use tokenizers::tokenizer::Tokenizer as HfTokenizer;
use tp_tokenizer::{EncodedOffsets, Tokenizer, TokenizerError};

pub struct HuggingFaceAdapter {
    name: String,
    inner: HfTokenizer,
    vocab: HashMap<u32, String>,
    special_ids: HashSet<u32>,
    special_tokens: Vec<String>,
}

impl HuggingFaceAdapter {
    pub fn from_file(
        name: impl Into<String>,
        path: impl AsRef<std::path::Path>,
        special_tokens: Vec<String>,
    ) -> Result<Self, TokenizerError> {
        let inner = HfTokenizer::from_file(path)
            .map_err(|error| TokenizerError::Backend(error.to_string()))?;
        let vocab = inner
            .get_vocab(true)
            .into_iter()
            .map(|(token, id)| (id, token))
            .collect();
        let special_ids = special_tokens
            .iter()
            .map(|token| {
                inner.token_to_id(token).ok_or_else(|| {
                    TokenizerError::Backend(format!(
                        "configured special token {token:?} is missing from the tokenizer"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            name: name.into(),
            inner,
            vocab,
            special_ids,
            special_tokens,
        })
    }
}

impl Tokenizer for HuggingFaceAdapter {
    fn name(&self) -> &str { &self.name }
    fn vocab_size(&self) -> usize { self.inner.get_vocab_size(true) }

    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError> {
        self.inner
            .encode(text, add_special_tokens)
            .map(|encoding| encoding.get_ids().to_vec())
            .map_err(|error| TokenizerError::Backend(error.to_string()))
    }

    fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        self.inner
            .encode(text, add_special_tokens)
            .map(|encoding| {
                (
                    encoding.get_ids().to_vec(),
                    encoding.get_offsets().to_vec(),
                )
            })
            .map_err(|error| TokenizerError::Backend(error.to_string()))
    }

    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError> {
        self.inner
            .decode(ids, skip_special_tokens)
            .map_err(|error| TokenizerError::Backend(error.to_string()))
    }

    fn id_to_token(&self, id: u32) -> Option<&str> {
        self.vocab.get(&id).map(String::as_str)
    }

    fn token_to_id(&self, token: &str) -> Option<u32> {
        self.inner.token_to_id(token)
    }

    fn vocab(&self) -> Vec<(u32, &str)> {
        self.vocab
            .iter()
            .map(|(&id, token)| (id, token.as_str()))
            .collect()
    }

    fn special_tokens(&self) -> &[String] { &self.special_tokens }

    fn is_special_token(&self, id: u32) -> bool {
        self.special_ids.contains(&id)
    }
}
```

Pass the same explicit special-token list that the application uses to define
the model's special-token semantics; added vocabulary entries are not
necessarily special tokens.

## SentencePiece

The [`sentencepiece`](https://crates.io/crates/sentencepiece) Rust binding
provides `SentencePieceProcessor::encode`, `decode_piece_ids`, and
`PieceWithId` byte spans. Its public API does not expose a borrowed
`id_to_piece` vocabulary lookup, so an adapter must load the model's vocabulary
metadata separately and retain it for `id_to_token`, `token_to_id`, and
`vocab`. Validate that the binding and processor can safely satisfy the
`Send + Sync` bounds required by `tp-tokenizer::Tokenizer`; do not add unsafe
thread-safety implementations around a native processor.

Add the bindings in the application crate:

```toml
tp-tokenizer = { path = "../crates/tp-tokenizer", default-features = false }
sentencepiece = "0.14"
```

The version string above should be replaced with the current compatible
release selected by the application. This adapter stores serialized model
bytes and creates a processor per call, so the wrapper itself contains only
`Send + Sync` data; this favors safe thread compatibility over per-call
performance. A production integration can cache processors per thread if the
binding's thread-safety requirements are respected.

```rust
use std::collections::{HashMap, HashSet};
use sentencepiece::{SentencePieceError, SentencePieceProcessor};
use tp_tokenizer::{EncodedOffsets, Tokenizer, TokenizerError};

pub struct SentencePieceAdapter {
    name: String,
    model: Vec<u8>,
    vocab: HashMap<u32, String>,
    token_ids: HashMap<String, u32>,
    special_ids: HashSet<u32>,
    special_tokens: Vec<String>,
    bos: Option<u32>,
    eos: Option<u32>,
}

fn with_processor<T>(
    model: &[u8],
    f: impl FnOnce(&SentencePieceProcessor) -> Result<T, SentencePieceError>,
) -> Result<T, TokenizerError> {
    let processor = SentencePieceProcessor::from_serialized_proto(model)
        .map_err(|error| TokenizerError::Backend(error.to_string()))?;
    f(&processor).map_err(|error| TokenizerError::Backend(error.to_string()))
}

impl SentencePieceAdapter {
    pub fn new(
        name: impl Into<String>,
        model: Vec<u8>,
        vocab: HashMap<u32, String>,
        special_tokens: Vec<(u32, String)>,
        bos: Option<u32>,
        eos: Option<u32>,
    ) -> Self {
        let token_ids = vocab
            .iter()
            .map(|(&id, token)| (token.clone(), id))
            .collect();
        let special_ids = special_tokens.iter().map(|(id, _)| *id).collect();
        let special_tokens = special_tokens.into_iter().map(|(_, token)| token).collect();
        Self {
            name: name.into(),
            model,
            vocab,
            token_ids,
            special_ids,
            special_tokens,
            bos,
            eos,
        }
    }

    fn encode_plain(&self, text: &str) -> Result<EncodedOffsets, TokenizerError> {
        with_processor(&self.model, |processor| {
            let pieces = processor.encode(text)?;
            Ok((
                pieces.iter().map(|piece| piece.id).collect(),
                pieces
                    .iter()
                    .map(|piece| (piece.span.0 as usize, piece.span.1 as usize))
                    .collect(),
            ))
        })
    }
}

impl Tokenizer for SentencePieceAdapter {
    fn name(&self) -> &str { &self.name }
    fn vocab_size(&self) -> usize { self.vocab.len() }

    fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TokenizerError> {
        self.encode_with_offsets(text, add_special_tokens)
            .map(|(ids, _)| ids)
    }

    fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TokenizerError> {
        let (mut ids, mut offsets) = self.encode_plain(text)?;
        if add_special_tokens {
            if let Some(bos) = self.bos {
                ids.insert(0, bos);
                offsets.insert(0, (0, 0));
            }
            if let Some(eos) = self.eos {
                ids.push(eos);
                offsets.push((text.len(), text.len()));
            }
        }
        Ok((ids, offsets))
    }

    fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TokenizerError> {
        let ids = if skip_special_tokens {
            ids.iter()
                .copied()
                .filter(|id| !self.special_ids.contains(id))
                .collect::<Vec<_>>()
        } else {
            ids.to_vec()
        };
        with_processor(&self.model, |processor| processor.decode_piece_ids(&ids))
    }

    fn id_to_token(&self, id: u32) -> Option<&str> {
        self.vocab.get(&id).map(String::as_str)
    }

    fn token_to_id(&self, token: &str) -> Option<u32> {
        self.token_ids.get(token).copied()
    }

    fn vocab(&self) -> Vec<(u32, &str)> {
        self.vocab
            .iter()
            .map(|(&id, token)| (id, token.as_str()))
            .collect()
    }

    fn special_tokens(&self) -> &[String] { &self.special_tokens }

    fn is_special_token(&self, id: u32) -> bool {
        self.special_ids.contains(&id)
    }
}
```

Load the serialized model and vocabulary map from trusted model metadata; the
`sentencepiece` binding does not expose a borrowed `id_to_piece` vocabulary
lookup. Verify `PieceWithId` spans against the original input's UTF-8
boundaries for the exact model and binding version. If normalization makes the
returned offsets refer to normalized text instead, return the trait's
offset-not-supported error rather than reporting them as original-input
offsets.

## Integration checks

For every backend, test multilingual and normalization-sensitive inputs,
special tokens both enabled and disabled, encode/decode behavior, offset
boundaries, model manifest checks, and behavior on invalid IDs. Multiple token
IDs may legitimately share one character-aligned span when the backend splits
the encoded bytes of a single Unicode scalar. A manifest hash should identify
the exact model asset, not just its display name.
