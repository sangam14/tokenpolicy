# tp-provenance

Maps tokenizer byte spans to trust levels, remaps provenance through text
edits, and builds `SecurityTokenStream` values. It depends on tokenizer
offsets; the behavior for tokenizers without offsets is documented by the
builder API.

See [architecture](../../docs/ARCHITECTURE.md) and the
[threat model](../../docs/THREAT_MODEL.md).
