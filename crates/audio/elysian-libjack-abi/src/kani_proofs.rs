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

#[kani::proof]
fn kani_jack_buffer_and_sample_rate_bounds() {
    let nframes: u32 = kani::any();
    if crate::core::validate_buffer_size(nframes) {
        assert!(nframes >= crate::core::JACK_MIN_BUFFER_SIZE);
        assert!(nframes <= crate::core::JACK_MAX_BUFFER_SIZE);
        assert!(nframes.is_power_of_two());
    }
    let hz: u32 = kani::any();
    if crate::core::validate_sample_rate(hz) {
        assert!(hz >= crate::core::JACK_MIN_SAMPLE_RATE);
        assert!(hz <= crate::core::JACK_MAX_SAMPLE_RATE);
    }
}
