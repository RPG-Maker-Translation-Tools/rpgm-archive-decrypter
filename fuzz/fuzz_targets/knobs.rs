//! Choices a harness derives from the whole input, so that every input stays a plain archive that the seeds, the corpus
//! and the reference decoder understand. Any mutation changes every choice, which explores them at random.

pub struct Knobs(u64);

impl Knobs {
    /// FNV-1a over `data`, mixed with `salt` so that two users of one input make different choices.
    pub fn new(data: &[u8], salt: u64) -> Self {
        let hash = data.iter().fold(0xCBF2_9CE4_8422_2325_u64, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3)
        });
        Self(hash ^ salt)
    }

    /// `SplitMix64`.
    pub const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n`, or 0 when `n` is 0.
    #[allow(clippy::cast_possible_truncation)]
    pub const fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }

    /// True once in `n` times.
    pub const fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}
