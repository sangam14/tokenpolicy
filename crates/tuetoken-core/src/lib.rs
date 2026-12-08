//! `tuetoken-core` — Pure-Rust BPE tokenizer engine forked from
//! <https://github.com/tuetoken-org/tuetoken> (MIT License, Copyright (c) 2026 Vadim Borisov).
//!
//! All PyO3 / Python C-API dependencies have been removed.

#![allow(dead_code, unused_imports)]

mod blockscan;
mod bpe;
mod chunk_table;
mod cjk;
mod fast_load;
mod norm;
mod pretok;
mod pretok_pipe;
mod unicode;
mod unicode_tables;
mod utf8_simd;

use aho_corasick::{AhoCorasickBuilder, MatchKind};
use rustc_hash::FxHashMap;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TueTokenError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid tokenizer: {0}")]
    InvalidTokenizer(String),
    #[error("invalid token id: {0}")]
    InvalidTokenId(u32),
}

#[derive(Deserialize)]
struct RawTokenizerJson {
    #[serde(default)]
    added_tokens: Vec<RawAddedToken>,
    normalizer: Option<Value>,
    pre_tokenizer: Option<Value>,
    decoder: Option<Value>,
    model: Option<RawModel>,
}

#[derive(Deserialize)]
struct RawAddedToken {
    id: Option<u32>,
    content: Option<String>,
    #[serde(default)]
    special: bool,
    #[serde(default)]
    lstrip: bool,
    #[serde(default)]
    rstrip: bool,
}

#[derive(Deserialize)]
struct RawModel {
    #[serde(rename = "type")]
    model_type: Option<String>,
    #[serde(default)]
    byte_fallback: bool,
    #[serde(default)]
    vocab: Option<HashMap<String, u32>>,
    #[serde(default)]
    merges: Option<Vec<Value>>,
}

/// `(start, end)` UTF-8 byte offset span in input text.
pub type ByteOffset = (usize, usize);
/// Token IDs paired with their corresponding UTF-8 byte offsets.
pub type EncodedOffsets = (Vec<u32>, Vec<ByteOffset>);

/// Pure-Rust BPE tokenizer backed by `tuetoken`'s `MergeMap` and pre-tokenizer.
pub struct TueTokenizer {
    vocab: Vec<Option<String>>,
    token_to_id: FxHashMap<String, u32>,
    special_tokens: Vec<String>,
    special_skip_mask: Vec<bool>,
    special_ac: Option<aho_corasick::AhoCorasick>,
    special_ids: Vec<u32>,
    special_lstrip: Vec<bool>,
    special_rstrip: Vec<bool>,
    c2b: [u16; 324],
    singleton_u32: [u32; 256],
    byte_fast: bool,
    byte_fallback: bool,
    decode_strip_space: bool,
    char_ascii: [i32; 128],
    char_map: FxHashMap<u32, u32>,
    map: bpe::MergeMap,
    byte_arena: Vec<u8>,
    byte_span: Vec<(u32, u32)>,
    normalizer: norm::Normalizer,
    fast_pretok: Option<pretok::Pretok>,
    pretok_pipe: Option<pretok_pipe::PretokPipe>,
}

fn bytes_to_unicode_table() -> [u16; 324] {
    let mut bs = [0u32; 256];
    let mut len = 0usize;
    for b in 33u32..=126 {
        bs[len] = b;
        len += 1;
    }
    for b in 161u32..=172 {
        bs[len] = b;
        len += 1;
    }
    for b in 174u32..=255 {
        bs[len] = b;
        len += 1;
    }
    let mut cs = bs;
    let mut n = 0u32;
    for b in 0u32..256 {
        if !bs[..len].contains(&b) {
            bs[len] = b;
            cs[len] = 256 + n;
            len += 1;
            n += 1;
        }
    }
    let mut c2b = [u16::MAX; 324];
    for i in 0..256 {
        c2b[cs[i] as usize] = bs[i] as u16;
    }
    c2b
}

fn decode_bytelevel_into(s: &str, c2b: &[u16; 324], out: &mut Vec<u8>) {
    for ch in s.chars() {
        let cp = ch as usize;
        if cp < 324 && c2b[cp] != u16::MAX {
            out.push(c2b[cp] as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
}

fn decode_byte_fallback_into(s: &str, out: &mut Vec<u8>) {
    let b = s.as_bytes();
    if b.len() == 6 && &b[..3] == b"<0x" && b[5] == b'>' {
        if let Ok(v) = u8::from_str_radix(&s[3..5], 16) {
            out.push(v);
            return;
        }
    }
    if s.contains('\u{2581}') {
        for ch in s.chars() {
            if ch == '\u{2581}' {
                out.push(b' ');
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    } else {
        out.extend_from_slice(b);
    }
}

fn detect_decode_strip(dec: &Value) -> bool {
    let is_strip = |v: &Value| {
        v.get("type").and_then(|t| t.as_str()) == Some("Strip")
            && v.get("content").and_then(|c| c.as_str()) == Some(" ")
            && v.get("start").and_then(|s| s.as_u64()).unwrap_or(0) > 0
    };
    if is_strip(dec) {
        return true;
    }
    if dec.get("type").and_then(|v| v.as_str()) == Some("Sequence") {
        if let Some(arr) = dec.get("decoders").and_then(|v| v.as_array()) {
            return arr.iter().any(is_strip);
        }
    }
    false
}

fn detect_pretok(pre: &Value) -> Option<pretok::Pretok> {
    let t = pre.get("type")?.as_str()?;
    if t == "ByteLevel" {
        let aps = pre
            .get("add_prefix_space")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let use_regex = pre
            .get("use_regex")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        return if !aps && use_regex {
            Some(pretok::Pretok::Word(false))
        } else {
            None
        };
    }
    if t != "Sequence" {
        return None;
    }
    let pts = pre.get("pretokenizers")?.as_array()?;
    if pts.len() != 2 {
        return None;
    }
    if pts[1].get("type").and_then(|v| v.as_str()) != Some("ByteLevel") {
        return None;
    }
    let bl_aps = pts[1]
        .get("add_prefix_space")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let bl_use_regex = pts[1]
        .get("use_regex")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    if bl_aps {
        return None;
    }
    match pts[0].get("type").and_then(|v| v.as_str())? {
        "Digits" => {
            let indiv = pts[0]
                .get("individual_digits")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if indiv && bl_use_regex {
                Some(pretok::Pretok::Word(true))
            } else {
                None
            }
        }
        "Split" => {
            if bl_use_regex {
                return None;
            }
            let beh = pts[0]
                .get("behavior")
                .and_then(|v| v.as_str())
                .unwrap_or("Isolated");
            let inv = pts[0]
                .get("invert")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let total_ok = (beh == "Isolated" && !inv) || (beh == "Removed" && inv);
            if !total_ok {
                return None;
            }
            let raw_pat = pts[0].get("pattern")?.get("Regex")?.as_str()?;
            match_fast_split_regex(raw_pat)
        }
        _ => None,
    }
}

fn byte_to_bytelevel_char(b: u8, c2b: &[u16; 324]) -> char {
    for (cp, &val) in c2b.iter().enumerate() {
        if val == b as u16 {
            return char::from_u32(cp as u32).unwrap_or('\u{FFFD}');
        }
    }
    '\u{FFFD}'
}

fn parse_merge_entry(val: &Value) -> Result<(String, String), TueTokenError> {
    match val {
        Value::String(s) => {
            let mut parts = s.splitn(2, ' ');
            let a = parts
                .next()
                .ok_or_else(|| TueTokenError::InvalidTokenizer("empty merge".into()))?;
            let b = parts
                .next()
                .ok_or_else(|| TueTokenError::InvalidTokenizer(format!("invalid merge: {s}")))?;
            Ok((a.to_string(), b.to_string()))
        }
        Value::Array(arr) if arr.len() == 2 => {
            let a = arr[0]
                .as_str()
                .ok_or_else(|| TueTokenError::InvalidTokenizer("non-string merge part".into()))?;
            let b = arr[1]
                .as_str()
                .ok_or_else(|| TueTokenError::InvalidTokenizer("non-string merge part".into()))?;
            Ok((a.to_string(), b.to_string()))
        }
        _ => Err(TueTokenError::InvalidTokenizer(
            "unsupported merge format".into(),
        )),
    }
}

fn align_offsets_to_utf8_boundaries(text: &str, offsets: &mut [(usize, usize)]) {
    // Byte-level tokenization can split one UTF-8 scalar across multiple token IDs.
    for (start, end) in offsets {
        *start = (*start).min(text.len());
        *end = (*end).clamp(*start, text.len());

        while *start > 0 && !text.is_char_boundary(*start) {
            *start -= 1;
        }
        while *end < text.len() && !text.is_char_boundary(*end) {
            *end += 1;
        }
    }
}

impl TueTokenizer {
    /// Load a tokenizer from a HuggingFace `tokenizer.json` file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, TueTokenError> {
        let bytes = std::fs::read(path)?;
        Self::from_json_bytes(&bytes)
    }

    /// Load a tokenizer from HuggingFace `tokenizer.json` bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, TueTokenError> {
        let raw_str = simdutf8::basic::from_utf8(bytes)
            .map_err(|e| TueTokenError::InvalidTokenizer(format!("invalid UTF-8: {e}")))?;

        let raw: RawTokenizerJson = serde_json::from_str(raw_str)
            .map_err(|e| TueTokenError::InvalidTokenizer(format!("bad JSON: {e}")))?;

        let model = raw
            .model
            .ok_or_else(|| TueTokenError::InvalidTokenizer("missing 'model' section".into()))?;

        if let Some(ref mt) = model.model_type {
            if mt != "BPE" {
                return Err(TueTokenError::InvalidTokenizer(format!(
                    "unsupported model type {mt:?}: only BPE is supported"
                )));
            }
        }

        let vocab_map = model
            .vocab
            .ok_or_else(|| TueTokenError::InvalidTokenizer("missing 'model.vocab'".into()))?;

        let c2b = bytes_to_unicode_table();

        let mut max_id = vocab_map.values().copied().max().unwrap_or(0) as usize;
        for at in &raw.added_tokens {
            if let Some(id) = at.id {
                max_id = max_id.max(id as usize);
            }
        }
        let sparse_limit = (vocab_map.len() + raw.added_tokens.len())
            .saturating_mul(8)
            .saturating_add(4096)
            .min(2_000_000);
        if max_id > sparse_limit {
            return Err(TueTokenError::InvalidTokenizer(format!(
                "token id {max_id} exceeds sparse vocab limit ({sparse_limit})"
            )));
        }
        let vocab_size = if vocab_map.is_empty() && raw.added_tokens.is_empty() {
            0
        } else {
            max_id + 1
        };

        let mut vocab = vec![None; vocab_size];
        let mut token_to_id = FxHashMap::with_capacity_and_hasher(vocab_size, Default::default());
        for (tok, id) in vocab_map {
            let idx = id as usize;
            if idx < vocab.len() {
                vocab[idx] = Some(tok.clone());
            }
            token_to_id.insert(tok, id);
        }

        let mut special_tokens = Vec::new();
        let mut special_skip_mask = vec![false; vocab_size];
        let mut special_patterns = Vec::new();
        let mut special_ids = Vec::new();
        let mut special_lstrip = Vec::new();
        let mut special_rstrip = Vec::new();

        for at in raw.added_tokens {
            let (Some(id), Some(content)) = (at.id, at.content) else {
                continue;
            };
            if content.is_empty() {
                continue;
            }
            let idx = id as usize;
            if idx < vocab.len() && vocab[idx].is_none() {
                vocab[idx] = Some(content.clone());
            }
            token_to_id.entry(content.clone()).or_insert(id);

            if at.special {
                if idx < special_skip_mask.len() {
                    special_skip_mask[idx] = true;
                }
                special_tokens.push(content.clone());
            }
            special_patterns.push(content);
            special_ids.push(id);
            special_lstrip.push(at.lstrip);
            special_rstrip.push(at.rstrip);
        }

        let special_ac = if special_patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&special_patterns)
                    .map_err(|e| TueTokenError::InvalidTokenizer(format!("aho-corasick: {e}")))?,
            )
        };

        let byte_fallback = model.byte_fallback;
        let mut singleton = [-1i32; 256];
        let mut singleton_u32 = [0u32; 256];
        let mut char_ascii = [-1i32; 128];
        let mut char_map = FxHashMap::default();

        if byte_fallback {
            for b in 0u8..=255 {
                let upper = format!("<0x{b:02X}>");
                let lower = format!("<0x{b:02x}>");
                let id = token_to_id
                    .get(&upper)
                    .or_else(|| token_to_id.get(&lower))
                    .copied();
                let Some(id) = id else {
                    return Err(TueTokenError::InvalidTokenizer(format!(
                        "missing byte_fallback token for byte 0x{b:02X}"
                    )));
                };
                singleton[b as usize] = id as i32;
                singleton_u32[b as usize] = id;
            }
            for (id, slot) in vocab.iter().enumerate() {
                if special_skip_mask.get(id).copied().unwrap_or(false) {
                    continue;
                }
                if let Some(tok) = slot {
                    let mut chars = tok.chars();
                    if let (Some(ch), None) = (chars.next(), chars.next()) {
                        let cp = ch as u32;
                        if cp < 128 {
                            char_ascii[cp as usize] = id as i32;
                        } else {
                            char_map.insert(cp, id as u32);
                        }
                    }
                }
            }
        } else {
            for b in 0u8..=255 {
                let ch = byte_to_bytelevel_char(b, &c2b);
                let mut s = [0u8; 4];
                let key = ch.encode_utf8(&mut s);
                let Some(&id) = token_to_id.get(key) else {
                    return Err(TueTokenError::InvalidTokenizer(format!(
                        "missing ByteLevel single-byte token for byte 0x{b:02x}"
                    )));
                };
                singleton[b as usize] = id as i32;
                singleton_u32[b as usize] = id;
            }
        }

        let mut merges = Vec::new();
        let mut produce_max = vec![0u32; vocab_size];
        let mut consume_min = vec![u32::MAX; vocab_size];
        if let Some(raw_merges) = model.merges {
            merges.reserve(raw_merges.len());
            for (rank, entry) in raw_merges.iter().enumerate() {
                let (a, b) = parse_merge_entry(entry)?;
                let mut merged = String::with_capacity(a.len() + b.len());
                merged.push_str(&a);
                merged.push_str(&b);
                if let (Some(&t1), Some(&t2), Some(&tg)) = (
                    token_to_id.get(&a),
                    token_to_id.get(&b),
                    token_to_id.get(&merged),
                ) {
                    let r = rank as u32;
                    if (t1 as usize) < vocab_size {
                        consume_min[t1 as usize] = consume_min[t1 as usize].min(r);
                    }
                    if (t2 as usize) < vocab_size {
                        consume_min[t2 as usize] = consume_min[t2 as usize].min(r);
                    }
                    if (tg as usize) < vocab_size {
                        produce_max[tg as usize] = produce_max[tg as usize].max(r);
                    }
                    merges.push((t1, t2, tg));
                }
            }
        }
        let monotonic =
            (0..vocab_size).all(|id| produce_max[id] == 0 || produce_max[id] < consume_min[id]);
        let mut map = bpe::MergeMap::new_with_opts(&merges, true, false);
        let byte_fast =
            !byte_fallback && monotonic && map.init_byte_tables(&singleton, &merges, monotonic);

        let mut byte_arena = Vec::new();
        let mut byte_span = vec![(0u32, 0u32); vocab_size];
        for (id, slot) in vocab.iter().enumerate() {
            if let Some(tok) = slot {
                let start = byte_arena.len() as u32;
                if special_skip_mask.get(id).copied().unwrap_or(false) {
                    byte_arena.extend_from_slice(tok.as_bytes());
                } else if byte_fallback {
                    decode_byte_fallback_into(tok, &mut byte_arena);
                } else {
                    decode_bytelevel_into(tok, &c2b, &mut byte_arena);
                }
                let len = (byte_arena.len() as u32) - start;
                byte_span[id] = (start, len);
            }
        }

        let norm_val = raw.normalizer.unwrap_or(Value::Null);
        let normalizer = norm::Normalizer::from_json(&norm_val)
            .map_err(|e| TueTokenError::InvalidTokenizer(format!("normalizer: {e}")))?;

        let dec_val = raw.decoder.unwrap_or(Value::Null);
        let decode_strip_space = byte_fallback && detect_decode_strip(&dec_val);

        let pre_val = raw.pre_tokenizer.unwrap_or(Value::Null);
        let fast_pretok = (!byte_fallback).then(|| detect_pretok(&pre_val)).flatten();
        let pretok_pipe = if fast_pretok.is_some() {
            None
        } else {
            pretok_pipe::PretokPipe::from_json(&pre_val)
                .map_err(|e| TueTokenError::InvalidTokenizer(format!("pre_tokenizer: {e}")))?
        };

        Ok(Self {
            vocab,
            token_to_id,
            special_tokens,
            special_skip_mask,
            special_ac,
            special_ids,
            special_lstrip,
            special_rstrip,
            c2b,
            singleton_u32,
            byte_fast,
            byte_fallback,
            decode_strip_space,
            char_ascii,
            char_map,
            map,
            byte_arena,
            byte_span,
            normalizer,
            fast_pretok,
            pretok_pipe,
        })
    }

    /// Encode text into token IDs, optionally recognizing special/added tokens.
    pub fn encode(&self, text: &str, add_special_tokens: bool) -> Result<Vec<u32>, TueTokenError> {
        if !add_special_tokens || self.special_ac.is_none() {
            return self.encode_ordinary(text);
        }
        let ac = self.special_ac.as_ref().unwrap();
        let mut out = Vec::with_capacity(text.len() / 3 + 8);
        let mut last = 0usize;
        let n = text.len();

        for m in ac.find_iter(text) {
            let ms = m.start();
            let me = m.end();
            if ms < last {
                continue;
            }
            let pat = m.pattern().as_usize();
            let mut start = ms;
            let mut end = me;
            if self.special_lstrip[pat] {
                start = last + text[last..start].trim_end().len();
            }
            if self.special_rstrip[pat] {
                end = n - text[end..].trim_start().len();
            }
            if start > last {
                self.encode_fragment_into(&text[last..start], &mut out);
            }
            out.push(self.special_ids[pat]);
            last = end;
        }
        if last < n {
            self.encode_fragment_into(&text[last..], &mut out);
        }
        Ok(out)
    }

    /// Encode text into token IDs along with UTF-8 byte offsets in `text`.
    /// If one scalar maps to several byte-level tokens, their spans may overlap
    /// so each range remains on a valid UTF-8 boundary.
    pub fn encode_with_offsets(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<EncodedOffsets, TueTokenError> {
        let mut out = Vec::with_capacity(text.len() / 3 + 8);
        let mut offsets = Vec::with_capacity(text.len() / 3 + 8);

        if !add_special_tokens || self.special_ac.is_none() {
            self.encode_fragment_with_offsets(text, 0, &mut out, &mut offsets);
            align_offsets_to_utf8_boundaries(text, &mut offsets);
            return Ok((out, offsets));
        }

        let ac = self.special_ac.as_ref().unwrap();
        let mut last = 0usize;
        let n = text.len();

        for m in ac.find_iter(text) {
            let ms = m.start();
            let me = m.end();
            if ms < last {
                continue;
            }
            let pat = m.pattern().as_usize();
            let mut start = ms;
            let mut end = me;
            if self.special_lstrip[pat] {
                start = last + text[last..start].trim_end().len();
            }
            if self.special_rstrip[pat] {
                end = n - text[end..].trim_start().len();
            }
            if start > last {
                self.encode_fragment_with_offsets(&text[last..start], last, &mut out, &mut offsets);
            }
            out.push(self.special_ids[pat]);
            offsets.push((ms, me));
            last = end;
        }
        if last < n {
            self.encode_fragment_with_offsets(&text[last..], last, &mut out, &mut offsets);
        }
        align_offsets_to_utf8_boundaries(text, &mut offsets);
        Ok((out, offsets))
    }

    fn push_chunk_with_offsets(
        &self,
        chunk: &[u8],
        base: usize,
        out: &mut Vec<u32>,
        offsets: &mut Vec<(usize, usize)>,
    ) {
        let before = out.len();
        self.merge_chunk(chunk, out);
        let chunk_end = base + chunk.len();
        let mut cursor = base;
        for &id in &out[before..] {
            let len = self
                .byte_span
                .get(id as usize)
                .map(|&(_, l)| l as usize)
                .unwrap_or(0);
            let next = (cursor + len).min(chunk_end);
            offsets.push((cursor, next));
            cursor = next;
        }
    }

    fn encode_fragment_with_offsets(
        &self,
        text: &str,
        base_offset: usize,
        out: &mut Vec<u32>,
        offsets: &mut Vec<(usize, usize)>,
    ) {
        if text.is_empty() {
            return;
        }
        let normalized = self.normalizer.apply(text);
        if !self.byte_fallback && matches!(normalized, std::borrow::Cow::Borrowed(_)) {
            if let Some(k) = self.fast_pretok {
                let bytes = text.as_bytes();
                let mut pos = 0;
                while pos < bytes.len() {
                    let end = pretok::next_chunk_end(k, bytes, pos)
                        .max(pos + 1)
                        .min(bytes.len());
                    self.push_chunk_with_offsets(&bytes[pos..end], base_offset + pos, out, offsets);
                    pos = end;
                }
                return;
            }
            if let Some(ref pipe) = self.pretok_pipe {
                if pipe.is_slice_only() {
                    let ranges = pipe.chunk_ranges(text);
                    let bytes = text.as_bytes();
                    for (s, e) in ranges {
                        self.push_chunk_with_offsets(&bytes[s..e], base_offset + s, out, offsets);
                    }
                    return;
                }
            } else {
                self.push_chunk_with_offsets(text.as_bytes(), base_offset, out, offsets);
                return;
            }
        }
        // Fallback when normalization or a transforming pre-tokenizer alters byte lengths.
        let before = out.len();
        self.encode_fragment_into(text, out);
        let span = (base_offset, base_offset + text.len());
        offsets.resize(offsets.len() + (out.len() - before), span);
    }

    /// Encode ordinary text without special-token splitting.
    pub fn encode_ordinary(&self, text: &str) -> Result<Vec<u32>, TueTokenError> {
        let mut out = Vec::with_capacity(text.len() / 3 + 8);
        self.encode_fragment_into(text, &mut out);
        Ok(out)
    }

    fn merge_token_vec(&self, orig_tokens: Vec<u32>, out: &mut Vec<u32>) {
        if orig_tokens.is_empty() {
            return;
        }
        let mut tokens = orig_tokens.clone();
        let mut ranks = Vec::new();
        let mut ntok = Vec::new();
        let mut src = Vec::new();
        let mut nrank = Vec::new();
        if !bpe::merge(
            &mut tokens,
            &self.map,
            &mut ranks,
            &mut ntok,
            &mut src,
            &mut nrank,
        ) {
            tokens = orig_tokens;
            let mut scratch = bpe::CanonScratch::default();
            bpe::merge_canonical(&mut tokens, &self.map, &mut scratch);
        }
        out.extend_from_slice(&tokens);
    }

    fn merge_chunk(&self, chunk: &[u8], out: &mut Vec<u32>) {
        if chunk.is_empty() {
            return;
        }
        if self.byte_fallback {
            if let Ok(s) = std::str::from_utf8(chunk) {
                let mut orig_tokens = Vec::with_capacity(s.len());
                for ch in s.chars() {
                    let cp = ch as u32;
                    let mapped = if cp < 128 {
                        let id = self.char_ascii[cp as usize];
                        if id >= 0 {
                            Some(id as u32)
                        } else {
                            None
                        }
                    } else {
                        self.char_map.get(&cp).copied()
                    };
                    if let Some(id) = mapped {
                        orig_tokens.push(id);
                    } else {
                        let mut buf = [0u8; 4];
                        for &b in ch.encode_utf8(&mut buf).as_bytes() {
                            orig_tokens.push(self.singleton_u32[b as usize]);
                        }
                    }
                }
                self.merge_token_vec(orig_tokens, out);
                return;
            }
        }
        if self.byte_fast && chunk.len() <= 64 {
            bpe::merge_bytes_into(chunk, &self.singleton_u32, &self.map, out);
            return;
        }
        let orig_tokens: Vec<u32> = chunk
            .iter()
            .map(|&b| self.singleton_u32[b as usize])
            .collect();
        self.merge_token_vec(orig_tokens, out);
    }

    fn encode_fragment_into(&self, text: &str, out: &mut Vec<u32>) {
        if text.is_empty() {
            return;
        }
        let normalized = self.normalizer.apply(text);
        let s = normalized.as_ref();
        if let Some(k) = self.fast_pretok {
            let bytes = s.as_bytes();
            let mut pos = 0;
            while pos < bytes.len() {
                let end = pretok::next_chunk_end(k, bytes, pos)
                    .max(pos + 1)
                    .min(bytes.len());
                self.merge_chunk(&bytes[pos..end], out);
                pos = end;
            }
        } else if let Some(ref pipe) = self.pretok_pipe {
            let mut ps = pretok_pipe::PipeScratch::default();
            pipe.for_each_chunk(s, true, &self.c2b, &mut ps, |chunk_bytes| {
                self.merge_chunk(chunk_bytes, out);
            });
        } else {
            self.merge_chunk(s.as_bytes(), out);
        }
    }

    /// Decode token IDs back into a UTF-8 string.
    pub fn decode(&self, ids: &[u32], skip_special_tokens: bool) -> Result<String, TueTokenError> {
        let mut buf = Vec::with_capacity(ids.len() * 4);
        for &id in ids {
            let idx = id as usize;
            if idx >= self.byte_span.len() {
                return Err(TueTokenError::InvalidTokenId(id));
            }
            if skip_special_tokens && self.special_skip_mask.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let (start, len) = self.byte_span[idx];
            let s = start as usize;
            let e = s + len as usize;
            buf.extend_from_slice(&self.byte_arena[s..e]);
        }
        let slice = if self.decode_strip_space && buf.starts_with(b" ") {
            &buf[1..]
        } else {
            &buf[..]
        };
        Ok(String::from_utf8_lossy(slice).into_owned())
    }

    /// Count tokens for the given input text.
    pub fn count_tokens(
        &self,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<usize, TueTokenError> {
        Ok(self.encode(text, add_special_tokens)?.len())
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    pub fn token_to_id(&self, token: &str) -> Option<u32> {
        self.token_to_id.get(token).copied()
    }

    pub fn id_to_token(&self, id: u32) -> Option<&str> {
        self.vocab.get(id as usize).and_then(|o| o.as_deref())
    }

    pub fn special_tokens(&self) -> &[String] {
        &self.special_tokens
    }

    pub fn is_special_token(&self, id: u32) -> bool {
        self.special_skip_mask
            .get(id as usize)
            .copied()
            .unwrap_or(false)
    }

    /// Iterate over all `(id, token)` entries in the vocabulary.
    pub fn iter_vocab(&self) -> impl Iterator<Item = (u32, &str)> + '_ {
        self.vocab
            .iter()
            .enumerate()
            .filter_map(|(id, slot)| slot.as_deref().map(|tok| (id as u32, tok)))
    }

    /// Return the decoded raw bytes for a token ID, if present in the vocabulary.
    pub fn token_bytes(&self, id: u32) -> Option<&[u8]> {
        let idx = id as usize;
        if idx >= self.vocab.len() || self.vocab[idx].is_none() {
            return None;
        }
        let (start, len) = self.byte_span[idx];
        let s = start as usize;
        let e = s + len as usize;
        Some(&self.byte_arena[s..e])
    }
}

impl std::fmt::Debug for TueTokenizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TueTokenizer")
            .field("vocab_size", &self.vocab.len())
            .field("special_tokens", &self.special_tokens.len())
            .finish()
    }
}

fn norm_regex_escapes(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    for ch in pat.chars() {
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_exact_digit_branch(s: &str) -> Option<u32> {
    match s {
        r"\p{N}{1,3}" | r"\p{N}{1,3}+" => Some(3),
        r"\p{N}" | r"\p{N}{1}" => Some(1),
        r"\p{N}+" | r"\p{N}++" => Some(0),
        _ => None,
    }
}

fn is_exact_ws_tail(s: &str) -> bool {
    matches!(
        s,
        r"\s*[\r\n]+|\s+(?!\S)|\s+"
            | r"\s*[\r\n]|\s+(?!\S)|\s+"
            | r"\s++$|\s*[\r\n]|\s+(?!\S)|\s"
            | r"\s++$|\s*[\r\n]+|\s+(?!\S)|\s+"
    )
}

pub(crate) fn match_fast_split_regex(raw_pat: &str) -> Option<pretok::Pretok> {
    let pat = norm_regex_escapes(raw_pat);
    if matches!(
        pat.as_str(),
        r"'(?:[sdmt]|ll|ve|re)| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+"
            | r"'(?:[sdmt]|ll|ve|re)| ?\p{L}++| ?\p{N}++| ?[^\s\p{L}\p{N}]++|\s++$|\s+(?!\S)|\s+"
            | r"'(?:[sdmt]|ll|ve|re)| ?\p{L}++| ?\p{N}++| ?[^\s\p{L}\p{N}]++|\s++$|\s+(?!\S)|\s"
    ) {
        return Some(pretok::Pretok::Word(false));
    }
    let rest_after_contr = pat
        .strip_prefix(r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|")
        .or_else(|| pat.strip_prefix(r"'(?i:[sdmt]|ll|ve|re)|"));
    if let Some(rest) = rest_after_contr {
        let (marks, rest) = if let Some(r) = rest
            .strip_prefix(r"[^\r\n\p{L}\p{N}]?\p{L}+|")
            .or_else(|| rest.strip_prefix(r"[^\r\n\p{L}\p{N}]?+\p{L}+|"))
            .or_else(|| rest.strip_prefix(r"[^\r\n\p{L}\p{N}]?+\p{L}++|"))
        {
            (false, r)
        } else {
            (
                true,
                rest.strip_prefix(r"[^\r\n\p{L}\p{N}]?[\p{L}\p{M}]+|")?,
            )
        };
        let (dig_part, rest) = rest.split_once('|')?;
        let max_digits = parse_exact_digit_branch(dig_part)?;
        let (no_nl, rest) = if marks {
            if let Some(r) = rest.strip_prefix(r" ?[^\s\p{L}\p{M}\p{N}]+[\r\n]*|") {
                (false, r)
            } else {
                let r = rest
                    .strip_prefix(r" ?[^\s\p{L}\p{M}\p{N}\r\n]+|")
                    .or_else(|| rest.strip_prefix(r" ?[^\s\p{L}\p{M}\p{N}]+|"))?;
                (true, r)
            }
        } else if let Some(r) = rest
            .strip_prefix(r" ?[^\s\p{L}\p{N}]+[\r\n]*|")
            .or_else(|| rest.strip_prefix(r" ?[^\s\p{L}\p{N}]++[\r\n]*|"))
            .or_else(|| rest.strip_prefix(r" ?[^\s\p{L}\p{N}]++[\r\n]*+|"))
        {
            (false, r)
        } else {
            let r = rest
                .strip_prefix(r" ?[^\s\p{L}\p{N}\r\n]+|")
                .or_else(|| rest.strip_prefix(r" ?[^\s\p{L}\p{N}]+|"))?;
            (true, r)
        };
        if is_exact_ws_tail(rest) {
            return Some(pretok::Pretok::Generic {
                max_digits,
                marks,
                no_nl,
            });
        }
        return None;
    }
    const CAMEL_CONTR: &str = concat!(
        r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|",
        r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|"
    );
    const CAMEL_NO_CONTR: &str = concat!(
        r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+|",
        r"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*|"
    );
    let (contractions, rest) = if let Some(r) = pat.strip_prefix(CAMEL_CONTR) {
        (true, r)
    } else {
        (false, pat.strip_prefix(CAMEL_NO_CONTR)?)
    };
    let (dig_part, rest) = rest.split_once('|')?;
    let max_digits = parse_exact_digit_branch(dig_part)?;
    let rest = rest.strip_prefix(r" ?[^\s\p{L}\p{N}]+[\r\n/]*|")?;
    if is_exact_ws_tail(rest) {
        return Some(pretok::Pretok::CamelCase {
            contractions,
            max_digits,
        });
    }
    None
}
