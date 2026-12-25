//! Zero-`kani::assume` bounded model checking proofs for `elysian-relibc-verify`.

use super::*;

#[kani::proof]
fn kani_relocation_bounds_and_alignment_sound() {
    let offset: u64 = kani::any();
    let mapped_len: u64 = kani::any();
    let sym_index: u32 = kani::any();
    let sym_count: u32 = kani::any();
    let kind = if kani::any() {
        RelocKind::Abs64
    } else if kani::any() {
        RelocKind::Relative
    } else {
        RelocKind::Abs32
    };
    let res = validate_relocation(
        RelocEntry {
            offset,
            kind,
            sym_index,
        },
        mapped_len,
        sym_count,
    );
    if let Ok(end) = res {
        assert_eq!(offset & (kind.width() - 1), 0);
        assert!(end <= mapped_len);
        assert!(end > offset);
        if !matches!(kind, RelocKind::Relative) {
            assert!(sym_index < sym_count);
        }
    }
}

#[kani::proof]
fn kani_relro_protection_wx_and_alignment() {
    let vaddr: u64 = kani::any();
    let memsz: u64 = kani::any();
    let executable: bool = kani::any();
    let image_size: u64 = kani::any();
    let res = check_relro_protection(
        RelroSegment {
            vaddr,
            memsz,
            executable,
        },
        image_size,
    );
    if let Ok((start, end)) = res {
        assert!(!executable);
        assert!(memsz > 0);
        assert_eq!(start & (PAGE_SIZE_4K - 1), 0);
        assert_eq!(end & (PAGE_SIZE_4K - 1), 0);
        assert!(end > start);
        assert!(end <= image_size);
    }
}

#[kani::proof]
fn kani_memcpy_overlap_symmetry_and_rejection() {
    let a_base: u64 = kani::any();
    let b_base: u64 = kani::any();
    let len = usize::from(kani::any::<u8>() & 7);
    let src = [0x5Au8; 8];
    let mut dst_a = [0u8; 8];
    let mut dst_b = [0u8; 8];
    let ab = memcpy_model(a_base, b_base, len, &mut dst_a, &src);
    let ba = memcpy_model(b_base, a_base, len, &mut dst_b, &src);
    assert_eq!(ab.is_ok(), ba.is_ok());
    if let (Some(a_end), Some(b_end)) = (
        a_base.checked_add(len as u64),
        b_base.checked_add(len as u64),
    ) && len > 0
    {
        assert_eq!(ab.is_ok(), !(a_base < b_end && b_base < a_end));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_strlcpy_always_nul_terminates() {
    let src: [u8; 8] = kani::any();
    let dst_len = usize::from(kani::any::<u8>() & 7) + 1;
    let mut dst = [0xFFu8; 8];
    let ret = strlcpy_model(&mut dst[..dst_len], &src);
    let term_idx = ret.min(dst_len - 1);
    assert_eq!(dst[term_idx], 0);
    assert!(ret <= src.len());
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_bounded_ring_never_exceeds_capacity() {
    let mut ring = BoundedRing::<4>::new();
    let mut pushed = 0usize;
    let mut step = 0usize;
    while step < 5 {
        if kani::any() {
            let v: u8 = kani::any();
            if ring.push(v).is_ok() {
                pushed += 1;
            }
        } else if ring.pop().is_some() {
            pushed -= 1;
        }
        assert_eq!(ring.len(), pushed);
        assert!(ring.len() <= 4);
        step += 1;
    }
}

#[kani::proof]
fn kani_elyld_pie_relro_wx_rejects_wx_and_overflow() {
    let seg = ldso::LoadSegmentMeta {
        vaddr: kani::any(),
        memsz: kani::any(),
        flags: kani::any(),
    };
    let image_size: u64 = kani::any();
    if ldso::validate_elyld_pie_relro_wx(&[seg], None, image_size).is_ok() {
        assert!(seg.memsz > 0);
        assert_ne!(
            seg.flags & (ldso::PF_W | ldso::PF_X),
            ldso::PF_W | ldso::PF_X
        );
        let end = seg.vaddr.checked_add(seg.memsz).unwrap();
        assert!(end <= image_size);
    }
}
