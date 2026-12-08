//! Integration tests of `rs-thread-embassy` (in `tests/`), kept out of that
//! crate so that it needs no dev-dependency on `rs-thread-sim`, whose test
//! harness depends on `rs-thread-embassy`.
//!
//! The library itself is empty (`no_std`, so the embedded workspace checks
//! build it too).
#![no_std]
