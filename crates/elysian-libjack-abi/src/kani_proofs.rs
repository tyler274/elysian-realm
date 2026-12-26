//! Zero-assumption Kani harnesses for `elysian-libjack-abi`.

use crate::core::{MAX_JACK_ABI_EPOCH, pack_jack_word, unpack_jack_word};

#[kani::proof]
fn kani_jack_word_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_JACK_ABI_EPOCH {
        MAX_JACK_ABI_EPOCH
    } else {
        epoch
    };
    let word = pack_jack_word(faulted, epoch);
    let (f2, e2) = unpack_jack_word(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}
