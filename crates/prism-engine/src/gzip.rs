//! Zero-dependency bounded RFC 1952 `gzip` (`.gz` / `.tar.gz`) decompressor built on `deflate.rs`.

use crate::deflate::{inflate_bounded, InflateError};

/// Decompress a single-member RFC 1952 `gzip` buffer in memory with a strict output cap.
pub fn gunzip_bounded(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 8 {
        return Err(InflateError::InvalidData("invalid gzip header"));
    }
    let flags = input[3];
    let mut pos = 10usize;

    // FEXTRA
    if (flags & 0x04) != 0 {
        if pos + 2 > input.len() {
            return Err(InflateError::InvalidData("truncated gzip FEXTRA length"));
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(xlen);
    }
    // FNAME
    if (flags & 0x08) != 0 {
        pos = skip_cstr(input, pos)?;
    }
    // FCOMMENT
    if (flags & 0x10) != 0 {
        pos = skip_cstr(input, pos)?;
    }
    // FHCRC
    if (flags & 0x02) != 0 {
        pos = pos.saturating_add(2);
    }
    if pos + 8 > input.len() {
        return Err(InflateError::InvalidData("truncated gzip body"));
    }

    let deflate_end = input.len() - 8;
    inflate_bounded(&input[pos..deflate_end], max_output_bytes)
}

fn skip_cstr(data: &[u8], mut pos: usize) -> Result<usize, InflateError> {
    while pos < data.len() {
        let b = data[pos];
        pos += 1;
        if b == 0 {
            return Ok(pos);
        }
    }
    Err(InflateError::InvalidData("unterminated gzip header string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gunzips_valid_rfc1952_stream_and_enforces_limit() {
        // gzip of "hello world" (fixed Huffman DEFLATE inside RFC 1952 header + 8-byte trailer).
        let mut gz = vec![
            0x1f, 0x8b, 0x08, 0x08, // magic + deflate + FNAME
            0x00, 0x00, 0x00, 0x00, // mtime
            0x00, 0x03, // xfl + os
            b'a', b'.', b't', b'x', b't', 0x00, // FNAME
        ];
        gz.extend_from_slice(&[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x01, 0x00,
        ]);
        gz.extend_from_slice(&[0u8; 8]); // trailer placeholder (CRC32 + ISIZE)

        assert_eq!(gunzip_bounded(&gz, 1024).unwrap(), b"hello world");
        assert_eq!(
            gunzip_bounded(&gz, 4),
            Err(InflateError::OutputLimitExceeded)
        );
        assert!(gunzip_bounded(b"not-gzip", 1024).is_err());
    }
}
