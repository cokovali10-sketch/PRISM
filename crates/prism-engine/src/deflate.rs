//! Safe, bounded, zero-dependency RFC 1951 `DEFLATE` decompressor (pure Rust `std`).
//!
//! Supports all three RFC 1951 block types:
//! - `BTYPE=00`: Uncompressed stored blocks
//! - `BTYPE=01`: Fixed Huffman codes (§3.2.6)
//! - `BTYPE=10`: Dynamic Huffman codes (§3.2.7)
//!
//! Enforces a strict `max_output_bytes` cap so zip-bombs fail fast without exhausting RAM.

const MAX_BITS: usize = 15;
const MAX_LCODES: usize = 286;
const MAX_DCODES: usize = 30;
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Failure reason returned by [`inflate_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InflateError {
    /// Decompressed output would exceed `max_output_bytes`.
    OutputLimitExceeded,
    /// Truncated, malformed, or invalid RFC 1951 stream.
    InvalidData(&'static str),
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn ensure(&mut self, n: u32) {
        while self.bits < n && self.pos < self.data.len() {
            self.buf |= (self.data[self.pos] as u64) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n);
        if self.bits < n {
            return Err(InflateError::InvalidData("unexpected end of bit stream"));
        }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
    }

    fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>, InflateError> {
        self.align_byte();
        let mut out = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
    }
}

struct Huffman {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &l in lengths {
            if l as usize > MAX_BITS {
                return Err(InflateError::InvalidData("huffman code length > 15"));
            }
            counts[l as usize] += 1;
        }
        if counts[0] as usize == lengths.len() {
            return Ok(Self {
                counts,
                symbols: Vec::new(),
            });
        }
        // Check for over-subscribed code space.
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err(InflateError::InvalidData("over-subscribed huffman tree"));
            }
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        for len in 1..MAX_BITS {
            offsets[len + 1] = offsets[len] + counts[len] as usize;
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize]] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=MAX_BITS {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return self
                    .symbols
                    .get(index + (code - first) as usize)
                    .copied()
                    .ok_or(InflateError::InvalidData("huffman symbol out of bounds"));
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(InflateError::InvalidData("invalid huffman code"))
    }
}

fn fixed_tables() -> Result<(Huffman, Huffman), InflateError> {
    let mut litlen = [0u8; 288];
    for l in &mut litlen[0..144] {
        *l = 8;
    }
    for l in &mut litlen[144..256] {
        *l = 9;
    }
    for l in &mut litlen[256..280] {
        *l = 7;
    }
    for l in &mut litlen[280..288] {
        *l = 8;
    }
    let dist = [5u8; 32];
    Ok((Huffman::build(&litlen)?, Huffman::build(&dist)?))
}

fn dynamic_tables(br: &mut BitReader<'_>) -> Result<(Huffman, Huffman), InflateError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > MAX_LCODES || hdist > MAX_DCODES {
        return Err(InflateError::InvalidData("too many huffman codes"));
    }

    let mut cl_lens = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lens[idx] = br.read_bits(3)? as u8;
    }
    let cl_tree = Huffman::build(&cl_lens)?;

    let total = hlit + hdist;
    let mut lens = vec![0u8; total];
    let mut i = 0usize;
    while i < total {
        let sym = cl_tree.decode(br)? as usize;
        if sym < 16 {
            lens[i] = sym as u8;
            i += 1;
        } else {
            let (val, rep) = match sym {
                16 => {
                    if i == 0 {
                        return Err(InflateError::InvalidData("repeat code with no prev length"));
                    }
                    (lens[i - 1], 3 + br.read_bits(2)? as usize)
                }
                17 => (0u8, 3 + br.read_bits(3)? as usize),
                18 => (0u8, 11 + br.read_bits(7)? as usize),
                _ => return Err(InflateError::InvalidData("invalid code length symbol")),
            };
            if i + rep > total {
                return Err(InflateError::InvalidData("code length repeat overflow"));
            }
            for _ in 0..rep {
                lens[i] = val;
                i += 1;
            }
        }
    }

    if lens[256] == 0 {
        return Err(InflateError::InvalidData("missing end-of-block code"));
    }
    Ok((
        Huffman::build(&lens[..hlit])?,
        Huffman::build(&lens[hlit..])?,
    ))
}

fn inflate_codes(
    br: &mut BitReader<'_>,
    litlen: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_output_bytes: usize,
) -> Result<(), InflateError> {
    loop {
        let sym = litlen.decode(br)? as usize;
        if sym < 256 {
            if out.len() >= max_output_bytes {
                return Err(InflateError::OutputLimitExceeded);
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let lidx = sym - 257;
            if lidx >= LEN_BASE.len() {
                return Err(InflateError::InvalidData("invalid length symbol"));
            }
            let length = LEN_BASE[lidx] + br.read_bits(LEN_EXTRA[lidx] as u32)? as usize;
            let dsym = dist.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(InflateError::InvalidData("invalid distance symbol"));
            }
            let distance = DIST_BASE[dsym] + br.read_bits(DIST_EXTRA[dsym] as u32)? as usize;
            if distance == 0 || distance > out.len() {
                return Err(InflateError::InvalidData("back-reference out of range"));
            }
            if out.len().saturating_add(length) > max_output_bytes {
                return Err(InflateError::OutputLimitExceeded);
            }
            for _ in 0..length {
                let b = out[out.len() - distance];
                out.push(b);
            }
        }
    }
}

/// Decompress a raw RFC 1951 `DEFLATE` stream into memory with a strict output size cap.
pub fn inflate_bounded(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, InflateError> {
    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_bits(16)? as usize;
                let nlen = br.read_bits(16)? as usize;
                if (len ^ 0xffff) != nlen {
                    return Err(InflateError::InvalidData("stored block LEN/NLEN mismatch"));
                }
                if out.len().saturating_add(len) > max_output_bytes {
                    return Err(InflateError::OutputLimitExceeded);
                }
                out.extend_from_slice(&br.read_bytes(len)?);
            }
            1 => {
                let (lt, dt) = fixed_tables()?;
                inflate_codes(&mut br, &lt, &dt, &mut out, max_output_bytes)?;
            }
            2 => {
                let (lt, dt) = dynamic_tables(&mut br)?;
                inflate_codes(&mut br, &lt, &dt, &mut out, max_output_bytes)?;
            }
            _ => return Err(InflateError::InvalidData("reserved DEFLATE block type 3")),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflates_stored_block_and_enforces_limit() {
        // BFINAL=1, BTYPE=00 (stored), LEN=5, NLEN=!5, "hello"
        let stream = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate_bounded(&stream, 64).unwrap(), b"hello");
        assert_eq!(
            inflate_bounded(&stream, 4),
            Err(InflateError::OutputLimitExceeded)
        );
    }

    #[test]
    fn inflates_fixed_huffman_block_with_secret() {
        // Fixed-Huffman DEFLATE of "hello world" (verified RFC 1951 vector).
        let stream = [
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x01, 0x00,
        ];
        assert_eq!(inflate_bounded(&stream, 1024).unwrap(), b"hello world");
    }

    #[test]
    fn rejects_invalid_and_truncated_streams() {
        assert!(inflate_bounded(&[0x01, 0x02, 0x03], 1024).is_err());
        assert!(inflate_bounded(&[0x07], 1024).is_err()); // BTYPE=3 reserved
        assert!(inflate_bounded(&[], 1024).is_err());
    }
}
