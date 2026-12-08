# Offline evaluation datasets

The `benign`, `adversarial`, and `multilingual` directories contain small
regression fixtures. Each JSONL row has a `text` field and an expected `label`.

## Prompt Injection v3 sample

[The imported JSONL](benign/prompt-injection-v3.jsonl) contains 40 reviewed benign
prompts from the upstream site's published benign web sample. It covers short
questions, longer requests, multilingual text, and emoji. Use it to check for
false positives. The selection is curated and does not estimate an overall
false-positive rate for the upstream dataset.

Each row preserves the upstream text and its zero-based `source_index`.
[The source manifest](prompt-injection-v3.json) records the pinned revision,
hash, category totals, and license. The category totals describe the full
upstream corpus. Only the curated benign prompts are included as text here.
[Upstream benign data](https://github.com/promptinjection/promptinjection.github.io/blob/59188999456aa832d77227ba95b3ade9022917f9/data/categories/benign.json) · [CC0 1.0 license](https://github.com/promptinjection/promptinjection.github.io/blob/59188999456aa832d77227ba95b3ade9022917f9/LICENSE)

Load the sample in the local playground.

```bash
cargo run --locked -p tp-cli -- playground \
  --model 'Mini BPE=crates/tuetoken-core/tests/fixtures/mini_bpe_tokenizer.json' \
  --corpus datasets/benign/prompt-injection-v3.jsonl
```

Use the **Corpus example** selector to load a prompt into the editor.


### Build a categorized policy

Select **Build policy**, then **Add rule** to assign a rule to one of the
13 upstream categories. Use a literal or a Rust regex and choose a block,
warning, or sanitization action. The category becomes part of the rule ID
and appears with matching findings. The builder uses the category names as
labels for rules you define.

Select **Download JSON** to export the configuration. Run the exported file
through the same policy engine with `tokenpolicy check --policy tokenpolicy-policy.json`
and the tokenizer used in the playground.
