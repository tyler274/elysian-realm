//! Integration tests for `elysian-rt-audio`.

use elysian_rt_audio::{
    AlsaPcmMmapDesc, AtomicAudioLatch, AudioError, MAX_MMAP_PERIODS, MAX_QUANTUM_NS,
    MAX_RING_CAPACITY, MAX_SPA_POD_BYTES, QuantumConfig, SAMPLE_RATE_48K, SAMPLE_RATE_96K,
    SAMPLE_RATE_192K, SpaPodHeader, SpscAudioRing, is_deadline_met, quantum_duration_ns,
    ring_available_read, ring_available_write, validate_alsa_mmap_desc, validate_quantum_config,
    validate_spa_pod_header,
};

#[test]
fn spsc_ring_wraparound_and_bounds() {
    assert_eq!(
        SpscAudioRing::new(0).err(),
        Some(AudioError::InvalidCapacity)
    );
    assert_eq!(
        SpscAudioRing::new(3).err(),
        Some(AudioError::InvalidCapacity)
    );
    assert_eq!(
        SpscAudioRing::new(MAX_RING_CAPACITY * 2).err(),
        Some(AudioError::InvalidCapacity)
    );

    let ring = SpscAudioRing::new(4).unwrap();
    assert!(ring.is_empty());
    assert_eq!(ring.pop(), Err(AudioError::BufferEmpty));

    for i in 0..4 {
        ring.push(i * 10).unwrap();
    }
    assert_eq!(ring.push(99), Err(AudioError::BufferFull));
    assert_eq!(ring.len(), 4);

    for i in 0..4 {
        assert_eq!(ring.pop(), Ok(i * 10));
    }
    assert_eq!(ring.pop(), Err(AudioError::BufferEmpty));

    // Wraparound stress across 64 samples.
    for i in 0..64 {
        ring.push(i).unwrap();
        assert_eq!(ring.pop(), Ok(i));
    }
    assert_eq!(ring_available_read(5, 2, 4), 3);
    assert_eq!(ring_available_write(5, 2, 4), 1);

    // Block push/pop partial fill, partial drain, and clear.
    assert_eq!(ring.push_block(&[10, 20, 30, 40, 50, 60]), 4);
    assert_eq!(ring.len(), 4);
    let mut half = [0i32; 2];
    assert_eq!(ring.pop_block(&mut half), 2);
    assert_eq!(half, [10, 20]);
    let mut tail = [0i32; 4];
    assert_eq!(ring.pop_block(&mut tail), 2);
    assert_eq!(&tail[..2], &[30, 40]);
    assert!(ring.is_empty());

    assert_eq!(ring.push_block(&[7, 8, 9]), 3);
    ring.clear();
    assert!(ring.is_empty());
    assert_eq!(ring.pop(), Err(AudioError::BufferEmpty));
}

#[test]
fn sub_2ms_quantum_scheduler_rates_and_rejections() {
    for &(rate, frames) in &[
        (SAMPLE_RATE_48K, 64u32),
        (SAMPLE_RATE_48K, 96),
        (SAMPLE_RATE_96K, 128),
        (SAMPLE_RATE_192K, 256),
    ] {
        let cfg = QuantumConfig {
            sample_rate_hz: rate,
            quantum_frames: frames,
            channels: 2,
        };
        let dur = validate_quantum_config(&cfg).expect("valid sub-2ms quantum");
        assert!(dur <= MAX_QUANTUM_NS);
        assert!(is_deadline_met(dur, dur));
        assert!(!is_deadline_met(dur + 1, dur));
    }

    // 48 kHz * 128 frames = 2.667 ms -> must reject.
    assert_eq!(
        validate_quantum_config(&QuantumConfig {
            sample_rate_hz: SAMPLE_RATE_48K,
            quantum_frames: 128,
            channels: 2,
        }),
        Err(AudioError::QuantumOutOfRange)
    );
    assert_eq!(
        validate_quantum_config(&QuantumConfig {
            sample_rate_hz: 44_100,
            quantum_frames: 64,
            channels: 2,
        }),
        Err(AudioError::UnsupportedSampleRate)
    );
    assert_eq!(quantum_duration_ns(SAMPLE_RATE_96K, 192), Some(2_000_000));
}

#[test]
fn spa_pod_and_alsa_mmap_validation() {
    let ok_pod = SpaPodHeader {
        size: 64,
        pod_type: 15,
    };
    assert_eq!(validate_spa_pod_header(ok_pod, 72), Ok(72));
    assert_eq!(
        validate_spa_pod_header(ok_pod, 71),
        Err(AudioError::InvalidDescriptor)
    );
    assert_eq!(
        validate_spa_pod_header(
            SpaPodHeader {
                size: 63,
                pod_type: 1
            },
            128
        ),
        Err(AudioError::InvalidDescriptor)
    );
    assert_eq!(
        validate_spa_pod_header(
            SpaPodHeader {
                size: 0,
                pod_type: 0
            },
            16
        ),
        Err(AudioError::InvalidDescriptor)
    );
    assert_eq!(
        validate_spa_pod_header(
            SpaPodHeader {
                size: (MAX_SPA_POD_BYTES + 8) as u32,
                pod_type: 1
            },
            MAX_SPA_POD_BYTES + 64
        ),
        Err(AudioError::InvalidDescriptor)
    );

    let ok_alsa = AlsaPcmMmapDesc {
        channels: 4,
        sample_rate_hz: SAMPLE_RATE_48K,
        period_frames: 64,
        periods: 4,
        bytes_per_sample: 4,
    };
    assert_eq!(validate_alsa_mmap_desc(&ok_alsa), Ok(4 * 4 * 64 * 4));
    assert_eq!(
        validate_alsa_mmap_desc(&AlsaPcmMmapDesc {
            periods: MAX_MMAP_PERIODS + 1,
            ..ok_alsa
        }),
        Err(AudioError::InvalidDescriptor)
    );
    assert_eq!(
        validate_alsa_mmap_desc(&AlsaPcmMmapDesc {
            bytes_per_sample: 8,
            ..ok_alsa
        }),
        Err(AudioError::InvalidDescriptor)
    );
}

#[test]
fn audio_latch_fault_is_absorbing() {
    let latch = AtomicAudioLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    latch.record_xrun();
    latch.latch_fault();
    latch.record_xrun();
    assert_eq!(latch.snapshot(), (true, 2));
}
