//! What the answers to a series of probes prove, on plain values and proved with Verus
//! (`scripts/verus.sh -p kage-verdict`).
//!
//! Reading an answer (is it an error page, how long did it take) is outside the proofs. Scripts
//! call these functions as `timing_verdict`, `sqli_verdict`, `race_answer` and `race_verdict`
//! (kage-hook).

#![forbid(unsafe_code)]

pub mod race;
pub mod sqli;
pub mod timing;
