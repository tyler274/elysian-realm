use super::*;

#[kani::proof]
fn kani_alsa_closed_is_terminal() {
    let target: u8 = kani::any();
    let to = match target % 8 {
        0 => AlsaPcmState::Open,
        1 => AlsaPcmState::Setup,
        2 => AlsaPcmState::Prepared,
        3 => AlsaPcmState::Running,
        4 => AlsaPcmState::Xrun,
        5 => AlsaPcmState::Draining,
        6 => AlsaPcmState::Paused,
        _ => AlsaPcmState::Closed,
    };
    let allowed = AlsaPcmCore::is_transition_allowed(AlsaPcmState::Closed, to);
    assert!(allowed == matches!(to, AlsaPcmState::Closed));
}

#[kani::proof]
fn kani_alsa_queued_frames_bounded() {
    let ring: u32 = kani::any();
    let appl: u32 = kani::any();
    let hw: u32 = kani::any();
    if ring > 0 && ring <= ALSA_MAX_FRAMES_PER_CALL && appl < ring && hw < ring {
        let q = if appl >= hw {
            appl - hw
        } else {
            ring - hw + appl
        };
        assert!(q < ring);
    }
}
