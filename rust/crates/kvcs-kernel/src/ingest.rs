// SPDX-License-Identifier: Apache-2.0
//! Deterministic UTF-8 / Unicode scalar document chunking and span anchoring for KVCS.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Deterministic character-indexed slice of a source document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextChunk {
    pub doc_id: String,
    pub block_id: String,
    pub char_start: usize,
    pub char_end: usize,
    pub text: Option<String>,
    pub quote_sha256: String,
    pub chunk_index: usize,
    pub preserve_paragraphs: bool,
    pub paragraph_index: Option<usize>,
}

/// Build an index mapping Unicode scalar offset `i` -> UTF-8 byte offset in `text` (length `chars + 1`).
fn build_char_to_byte(text: &str) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(text.len() + 1);
    for (byte_idx, _) in text.char_indices() {
        offsets.push(byte_idx);
    }
    offsets.push(text.len());
    offsets
}

/// Find non-overlapping matches of Python `\n\s*\n` in Unicode scalar index space.
///
/// Mirrors Python's greedy `re.compile(r"\n\s*\n")`: a match begins at `'\n'`, consumes any
/// Unicode whitespace greedily, and ends immediately after the last `'\n'` inside that
/// contiguous whitespace run (provided at least two `'\n'` exist in the run).
fn paragraph_break_spans(chars: &[char]) -> Vec<(usize, usize)> {
    let mut breaks = Vec::new();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '\n' {
            let mut j = i + 1;
            let mut last_nl: Option<usize> = None;
            while j < n && chars[j].is_whitespace() {
                if chars[j] == '\n' {
                    last_nl = Some(j);
                }
                j += 1;
            }
            if let Some(end_nl) = last_nl {
                let end = end_nl + 1;
                breaks.push((i, end));
                i = end;
                continue;
            }
        }
        i += 1;
    }
    breaks
}

fn paragraph_spans(chars: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut cursor = 0;
    for (b_start, b_end) in paragraph_break_spans(chars) {
        if b_start > cursor {
            spans.push((cursor, b_start));
        }
        cursor = b_end;
    }
    if cursor < chars.len() {
        spans.push((cursor, chars.len()));
    }
    spans
}

fn window_range(
    start: usize,
    end: usize,
    chunk_size: usize,
    overlap: usize,
) -> Vec<(usize, usize)> {
    let mut windows = Vec::new();
    let mut pos = start;
    while pos < end {
        let win_end = end.min(pos + chunk_size);
        windows.push((pos, win_end));
        if win_end == end {
            break;
        }
        pos = win_end - overlap;
    }
    windows
}

/// Deterministically slice `text` into Unicode-scalar-indexed `TextChunk` records with SHA-256 digests.
pub fn chunk_text(
    doc_id: &str,
    text: &str,
    block_prefix: &str,
    chunk_size: usize,
    overlap: usize,
    include_quote: bool,
    preserve_paragraphs: bool,
) -> Result<Vec<TextChunk>, &'static str> {
    if doc_id.trim().is_empty() || block_prefix.trim().is_empty() {
        return Err("INVALID_ARGUMENT");
    }
    if chunk_size < 1 || overlap >= chunk_size {
        return Err("INVALID_ARGUMENT");
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }

    let char_to_byte = build_char_to_byte(text);
    let total_chars = char_to_byte.len() - 1;
    let mut raw_spans: Vec<(usize, usize, Option<usize>)> = Vec::new();

    if preserve_paragraphs {
        let chars: Vec<char> = text.chars().collect();
        let paragraphs = paragraph_spans(&chars);
        let mut group_start: Option<usize> = None;
        let mut group_end: Option<usize> = None;
        let mut group_first_p_idx: Option<usize> = None;

        for (p_idx, (p_start, p_end)) in paragraphs.into_iter().enumerate() {
            if p_end - p_start > chunk_size {
                if let (Some(gs), Some(ge)) = (group_start.take(), group_end.take()) {
                    raw_spans.push((gs, ge, group_first_p_idx.take()));
                }
                for (w_start, w_end) in window_range(p_start, p_end, chunk_size, overlap) {
                    raw_spans.push((w_start, w_end, Some(p_idx)));
                }
                continue;
            }
            match (group_start, group_end) {
                (None, _) => {
                    group_start = Some(p_start);
                    group_end = Some(p_end);
                    group_first_p_idx = Some(p_idx);
                }
                (Some(gs), _) if p_end - gs <= chunk_size => {
                    group_end = Some(p_end);
                }
                (Some(gs), Some(ge)) => {
                    raw_spans.push((gs, ge, group_first_p_idx));
                    group_start = Some(p_start);
                    group_end = Some(p_end);
                    group_first_p_idx = Some(p_idx);
                }
                (Some(_), None) => unreachable!(),
            }
        }
        if let (Some(gs), Some(ge)) = (group_start, group_end) {
            raw_spans.push((gs, ge, group_first_p_idx));
        }
    } else {
        for (w_start, w_end) in window_range(0, total_chars, chunk_size, overlap) {
            raw_spans.push((w_start, w_end, None));
        }
    }

    let mut chunks = Vec::with_capacity(raw_spans.len());
    for (idx, (char_start, char_end, paragraph_index)) in raw_spans.into_iter().enumerate() {
        let b_start = char_to_byte[char_start];
        let b_end = char_to_byte[char_end];
        let slice_str = &text[b_start..b_end];
        let quote_sha256 = format!("{:x}", Sha256::digest(slice_str.as_bytes()));
        chunks.push(TextChunk {
            doc_id: doc_id.to_owned(),
            block_id: format!("{block_prefix}:{idx}"),
            char_start,
            char_end,
            text: if include_quote {
                Some(slice_str.to_owned())
            } else {
                None
            },
            quote_sha256,
            chunk_index: idx,
            preserve_paragraphs,
            paragraph_index,
        });
    }
    Ok(chunks)
}

/// Locate the non-overlapping `occurrence`-th match of `quote` inside `block_text` and compute offsets + digest.
pub fn span_for_substring(
    doc_id: &str,
    block_id: &str,
    block_text: &str,
    quote: &str,
    occurrence: usize,
) -> Result<(usize, usize, String), &'static str> {
    if doc_id.trim().is_empty() || block_id.trim().is_empty() || quote.is_empty() {
        return Err("INVALID_ARGUMENT");
    }
    let mut byte_search_from = 0usize;
    let mut matched_byte = None;
    for _ in 0..=occurrence {
        let Some(rel_idx) = block_text[byte_search_from..].find(quote) else {
            return Err("QUOTE_NOT_FOUND");
        };
        let abs_idx = byte_search_from + rel_idx;
        matched_byte = Some(abs_idx);
        byte_search_from = abs_idx + quote.len();
    }
    let b_start = matched_byte.ok_or("QUOTE_NOT_FOUND")?;
    let char_start = block_text[..b_start].chars().count();
    let char_end = char_start + quote.chars().count();
    let quote_sha256 = format!("{:x}", Sha256::digest(quote.as_bytes()));
    Ok((char_start, char_end, quote_sha256))
}
