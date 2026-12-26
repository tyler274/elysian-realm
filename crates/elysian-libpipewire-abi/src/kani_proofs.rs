//! Kani bounded model-checking proofs for `elysian-libpipewire-abi`.

use core::mem::{align_of, offset_of, size_of};

use crate::core::{
    ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_INIT_BIT, ABI_PROP_MAX_BYTES, ABI_PROP_MAX_ENTRIES,
    AtomicAbiLatch, LIBSPA_ABI_VERSION, MAX_ABI_HANDLES, PwAbiError, SpaHook, SpaInterface,
    SpaPodHeader,
};

#[kani::proof]
#[kani::unwind(2)]
fn kani_abi_latch_fault_absorbs() {
    let latch = AtomicAbiLatch::new();
    let do_init_first: bool = kani::any();
    if do_init_first {
        let ep1 = latch.init();
        assert!(ep1.is_ok());
    }
    let fault_ep = latch.fault();
    assert!(fault_ep >= 1);
    assert!(latch.is_faulted());
    assert_eq!(latch.init(), Err(PwAbiError::Faulted));
    let _ = latch.deinit();
    assert!(latch.is_faulted());
    assert_eq!(latch.init(), Err(PwAbiError::Faulted));
    const {
        assert!(ABI_INIT_BIT == 1);
        assert!(ABI_FAULT_BIT == 2);
        assert!(ABI_EPOCH_STEP == 4);
    }
}

#[kani::proof]
fn kani_spa_layout_and_caps() {
    let _ = LIBSPA_ABI_VERSION;
    assert_eq!(LIBSPA_ABI_VERSION, 2);
    assert_eq!(size_of::<SpaPodHeader>(), 8);
    assert_eq!(align_of::<SpaPodHeader>(), 4);
    assert_eq!(offset_of!(SpaPodHeader, size), 0);
    assert_eq!(offset_of!(SpaPodHeader, pod_type), 4);
    assert_eq!(size_of::<SpaInterface>(), 4 * size_of::<usize>());
    assert_eq!(offset_of!(SpaInterface, version), size_of::<usize>());
    assert_eq!(size_of::<SpaHook>(), 6 * size_of::<usize>());
    assert_eq!(offset_of!(SpaHook, priv_data), 5 * size_of::<usize>());
    assert!(MAX_ABI_HANDLES > 0);
    assert!(ABI_PROP_MAX_ENTRIES > 0);
    assert!(ABI_PROP_MAX_BYTES > 0);
}
