//! Shared helpers of the fuzz targets.

/// Deterministic xorshift RNG (the targets must be reproducible).
pub struct FixedRng(pub u64);

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x)
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for c in out.chunks_mut(8) {
            let v = self.try_next_u64()?.to_le_bytes();
            c.copy_from_slice(&v[..c.len()]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}

/// Apply mutations described by `data` to `buf`: each 3-byte group is
/// `(position, xor value)` with the position taken modulo the length; a
/// leading `0` byte group is skipped. Keeps structured inputs reaching
/// deep into the parsers.
pub fn mutate(buf: &mut [u8], data: &[u8]) {
    if buf.is_empty() {
        return;
    }
    for g in data.chunks_exact(3) {
        let pos = (usize::from(g[0]) << 8 | usize::from(g[1])) % buf.len();
        buf[pos] ^= g[2];
    }
}
