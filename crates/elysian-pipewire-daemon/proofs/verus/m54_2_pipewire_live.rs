// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
// Standalone Verus model for DAB-3461 (M54.2):
// Live PipeWire/JACK daemon transport bounds (`MAX_DAEMON_CLIENTS`,
// `MAX_CLIENT_RING_CAPACITY`, `MAX_SOCKET_PATH_BYTES`), double-buffer
// ring capacity invariant (`ring_cap >= 2 * quantum`), and `sun_path` length bound.

use vstd::prelude::*;

verus! {

pub const MAX_DAEMON_CLIENTS: usize = 64;
pub const MAX_CLIENT_RING_CAPACITY: usize = 4_096;
pub const MAX_SOCKET_PATH_BYTES: usize = 107;
pub const MAX_SOCKET_NAME_BYTES: usize = 64;
pub const LOW_LATENCY_MIN_FRAMES: u32 = 32;
pub const LOW_LATENCY_MAX_FRAMES: u32 = 64;

pub open spec fn spec_socket_path_valid(dir_len: int, name_len: int) -> bool {
    dir_len >= 2
        && name_len >= 1
        && name_len <= (MAX_SOCKET_NAME_BYTES as int)
        && dir_len + 1 + name_len <= (MAX_SOCKET_PATH_BYTES as int)
}

pub open spec fn spec_double_buffered_ring(ring_cap: int, quantum: int) -> bool {
    (LOW_LATENCY_MIN_FRAMES as int) <= quantum
        && quantum <= (LOW_LATENCY_MAX_FRAMES as int)
        && ring_cap <= (MAX_CLIENT_RING_CAPACITY as int)
        && ring_cap >= 2 * quantum
}

pub open spec fn spec_client_slot_valid(live_clients: int, max_clients: int) -> bool {
    1 <= max_clients
        && max_clients <= (MAX_DAEMON_CLIENTS as int)
        && 0 <= live_clients
        && live_clients <= max_clients
}

pub proof fn proof_socket_path_fits_sun_path(dir_len: int, name_len: int)
    requires
        spec_socket_path_valid(dir_len, name_len),
    ensures
        dir_len + 1 + name_len <= 107,
        dir_len + 1 + name_len < 108,
{
}

pub proof fn proof_ring_absorbs_two_quanta(ring_cap: int, quantum: int)
    requires
        spec_double_buffered_ring(ring_cap, quantum),
    ensures
        ring_cap - quantum >= quantum,
        ring_cap >= 64,
{
}

pub proof fn proof_connect_disconnect_preserves_bound(live_clients: int, max_clients: int)
    requires
        spec_client_slot_valid(live_clients, max_clients),
    ensures
        live_clients < max_clients ==> spec_client_slot_valid(live_clients + 1, max_clients),
        live_clients > 0 ==> spec_client_slot_valid(live_clients - 1, max_clients),
{
}

pub proof fn proof_m54_2_non_vacuous_witnesses()
    ensures
        // "/run/elysian-pipewire" (21) + "/" (1) + "pipewire-0" (10) = 32 <= 107
        spec_socket_path_valid(21, 10),
        // Oversized path rejected
        !spec_socket_path_valid(100, 10),
        // Empty socket name rejected
        !spec_socket_path_valid(21, 0),
        // Default ring (1024) >= 2 * default quantum (64)
        spec_double_buffered_ring(1_024, 64),
        // Undersized ring rejected
        !spec_double_buffered_ring(64, 64),
        // Valid and invalid client slot counts
        spec_client_slot_valid(32, 32),
        !spec_client_slot_valid(33, 32),
        !spec_client_slot_valid(1, 65),
{
}

} // verus!

fn main() {}
