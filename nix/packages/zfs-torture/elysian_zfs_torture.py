#!/usr/bin/env python3
"""Synthetic ZFS vdev torture, crash-replay, mirror-heal, and anti-clobber CLI.

Schema: elysian-zfs-torture/v1 (DAB-678 / Refs #40).

Safety invariant: operates exclusively on synthetic file-backed images inside
an explicitly validated ephemeral directory. Refuses protected device paths
(`/dev/nvme*`, `/dev/sd*`, `/dev/disk/*`, `/var/lib/sbctl`, `/boot`, `/efi`,
`/etc/secureboot`, `/proc`, `/sys`) and never invokes destructive commands on
real pools (`agents`, `rpool`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "elysian-zfs-torture/v1"

# OpenZFS vdev label & uberblock geometry (bytes).
LABEL_SIZE = 256 * 1024  # 256 KiB per label (L0, L1 at front; L2, L3 at back)
UBERBLOCK_ARRAY_OFFSET = 128 * 1024  # +128 KiB within each 256 KiB label
UBERBLOCK_SLOT_SIZE = 1024  # 1 KiB uberblock slot (ashift=12 uses 4 KiB on disk; 1 KiB header)
UBERBLOCK_SLOTS = 128
UBERBLOCK_MAGIC = 0x00BAB10C
ZFS_SPA_VERSION = 5000
PAYLOAD_OFFSET = 2 * LABEL_SIZE  # 512 KiB
PAYLOAD_SIZE = 64 * 1024  # 64 KiB synthetic payload region
IMAGE_SIZE = PAYLOAD_OFFSET + PAYLOAD_SIZE + 2 * LABEL_SIZE  # 1088 KiB

# Read-only Cyrene zpool ground truth (18 active features on `agents`, 19 on `rpool`).
AGENTS_FEATURES: tuple[str, ...] = (
    "empty_bpobj",
    "lz4_compress",
    "spacemap_histogram",
    "enabled_txg",
    "hole_birth",
    "extensible_dataset",
    "embedded_data",
    "userobj_accounting",
    "encryption",
    "project_quota",
    "spacemap_v2",
    "log_spacemap",
    "zstd_compress",
    "zilsaxattr",
    "head_errlog",
    "block_cloning",
    "vdev_zaps_v2",
    "block_cloning_endian",
)

RPOOL_FEATURES: tuple[str, ...] = AGENTS_FEATURES + ("large_dnode",)

FOR_WRITE_SENSITIVE_FEATURES: tuple[str, ...] = (
    "block_cloning",
    "block_cloning_endian",
    "zilsaxattr",
    "log_spacemap",
    "large_dnode",
    "vdev_zaps_v2",
    "head_errlog",
    "encryption",
)

PROTECTED_PATH_PREFIXES: tuple[str, ...] = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/hd",
    "/dev/vd",
    "/dev/zd",
    "/dev/disk",
    "/dev/zfs",
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/sys",
    "/proc",
)

PROTECTED_POOL_NAMES: frozenset[str] = frozenset({"agents", "rpool"})

PLAN_STAGES: tuple[str, ...] = (
    "agents_18_feature_replica",
    "rpool_19_feature_mirror_replica",
    "torn_write_crash_replay",
    "mirror_bitrot_single_leg_heal",
    "mirror_double_fault_refusal",
    "anti_clobber_planted_label",
    "anti_clobber_serial_wwn_mismatch",
    "openzfs_live_hook",
)

# Synthetic uberblock record inside each 1 KiB slot:
# <Q magic, Q version, Q txg, Q guid_sum, Q timestamp, 32s payload_sha256, Q flags>
UB_STRUCT = struct.Struct("<QQQQQ32sQ")
UB_FLAG_VALID = 0
UB_FLAG_TORN = 1

# Synthetic NV-meta tag in label byte 0..16: magic + pool_name (32B) + ashift + feature_count + guid.
LABEL_META_STRUCT = struct.Struct("<8s32sIIQ")
LABEL_META_MAGIC = b"ELYSZFS1"


@dataclass(frozen=True)
class PoolProfile:
    """Synthetic replica profile mirroring real Cyrene pool metadata."""

    name: str
    topology: str
    ashift: int
    autotrim: str
    compression: str
    encryption_summary: str
    features: tuple[str, ...]
    expected_serial: str
    expected_wwn: str
    synthetic_guid: int
    has_zle_zvol: bool = False
    has_brt_clone_ref: bool = False
    has_zilsaxattr: bool = True
    has_large_dnode: bool = False


AGENTS_PROFILE = PoolProfile(
    name="agents",
    topology="single-nvme-synthetic",
    ashift=12,
    autotrim="on",
    compression="zstd",
    encryption_summary="mixed(off + agents/coda=aes-256-gcm/raw)",
    features=AGENTS_FEATURES,
    expected_serial="SYNTH-980PRO-AGENTS-01",
    expected_wwn="eui.0000000000000001",
    synthetic_guid=0xA9E1750000000001,
    has_zle_zvol=False,
    has_brt_clone_ref=True,
    has_zilsaxattr=True,
    has_large_dnode=False,
)

RPOOL_PROFILE = PoolProfile(
    name="rpool",
    topology="mirror-2way-synthetic",
    ashift=12,
    autotrim="on",
    compression="zstd",
    encryption_summary="root=aes-256-gcm/passphrase + rpool/swap=zle-zvol",
    features=RPOOL_FEATURES,
    expected_serial="SYNTH-P310-RPOOL-A0",
    expected_wwn="eui.0000000000000002",
    synthetic_guid=0xB900100000000002,
    has_zle_zvol=True,
    has_brt_clone_ref=True,
    has_zilsaxattr=True,
    has_large_dnode=True,
)


class SafetyError(ValueError):
    """Raised when an operation violates fail-closed path or anti-clobber rules."""


def validate_ephemeral_workspace(raw_path: str) -> Path:
    """Validate that `raw_path` is a clean absolute path outside protected host trees."""
    if not raw_path or any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise SafetyError("refuse:invalid-path")
    if not raw_path.startswith("/"):
        raise SafetyError("refuse:relative-path")
    if ".." in Path(raw_path).parts:
        raise SafetyError("refuse:traversal-path")
    normalized = os.path.normpath(raw_path)
    resolved = os.path.realpath(normalized)
    for candidate in (normalized, resolved):
        for prefix in PROTECTED_PATH_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/") or (
                prefix in ("/dev/nvme", "/dev/sd", "/dev/hd", "/dev/vd", "/dev/zd")
                and candidate.startswith(prefix)
            ):
                raise SafetyError(f"refuse:protected-device-path:{prefix}")
    return Path(normalized)


def label_offsets(image_size: int = IMAGE_SIZE) -> tuple[int, int, int, int]:
    """Return byte offsets for L0, L1 (front) and L2, L3 (back)."""
    if image_size < PAYLOAD_OFFSET + PAYLOAD_SIZE + 2 * LABEL_SIZE:
        raise ValueError("image_size too small for 4-label ring")
    return (
        0,
        LABEL_SIZE,
        image_size - 2 * LABEL_SIZE,
        image_size - LABEL_SIZE,
    )


def build_synthetic_payload(profile: PoolProfile, txg: int, seed: int) -> bytes:
    """Build deterministic synthetic payload bytes representing pool datasets/features."""
    doc = {
        "pool": profile.name,
        "topology": profile.topology,
        "txg": txg,
        "ashift": profile.ashift,
        "autotrim": profile.autotrim,
        "compression": profile.compression,
        "encryption": profile.encryption_summary,
        "features": sorted(profile.features),
        "feature_count": len(profile.features),
        "zle_zvol": profile.has_zle_zvol,
        "brt_clone_ref": profile.has_brt_clone_ref,
        "zilsaxattr": profile.has_zilsaxattr,
        "large_dnode": profile.has_large_dnode,
        "seed": seed,
    }
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) > PAYLOAD_SIZE:
        raise ValueError("synthetic payload exceeds PAYLOAD_SIZE")
    # Deterministic padding derived from seed+txg so bit-rot tests cover full payload.
    rng = random.Random(seed ^ (txg * 0x9E3779B1))
    pad_len = PAYLOAD_SIZE - len(raw)
    pad = rng.randbytes(pad_len)
    return raw + pad


def pack_label_meta(profile: PoolProfile) -> bytes:
    name_bytes = profile.name.encode("utf-8")[:32].ljust(32, b"\x00")
    return LABEL_META_STRUCT.pack(
        LABEL_META_MAGIC,
        name_bytes,
        profile.ashift,
        len(profile.features),
        profile.synthetic_guid,
    )


def unpack_label_meta(buf: bytes) -> dict[str, Any] | None:
    if len(buf) < LABEL_META_STRUCT.size:
        return None
    magic, name_raw, ashift, feature_count, guid = LABEL_META_STRUCT.unpack_from(buf, 0)
    if magic != LABEL_META_MAGIC:
        return None
    return {
        "pool": name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
        "ashift": ashift,
        "feature_count": feature_count,
        "guid": guid,
    }


def write_uberblock(
    image: bytearray,
    label_off: int,
    slot: int,
    *,
    magic: int,
    txg: int,
    guid_sum: int,
    payload_sha256: bytes,
    flags: int = UB_FLAG_VALID,
) -> None:
    if not (0 <= slot < UBERBLOCK_SLOTS):
        raise ValueError("uberblock slot out of range")
    off = label_off + UBERBLOCK_ARRAY_OFFSET + slot * UBERBLOCK_SLOT_SIZE
    UB_STRUCT.pack_into(
        image,
        off,
        magic,
        ZFS_SPA_VERSION,
        txg,
        guid_sum,
        1797850000 + txg,
        payload_sha256,
        flags,
    )


def create_vdev_image(path: Path, profile: PoolProfile, txg: int, seed: int) -> bytes:
    """Create a synthetic 4-label vdev image file and return its payload SHA-256."""
    payload = build_synthetic_payload(profile, txg, seed)
    digest = hashlib.sha256(payload).digest()
    buf = bytearray(IMAGE_SIZE)
    meta = pack_label_meta(profile)
    for l_off in label_offsets(IMAGE_SIZE):
        buf[l_off : l_off + len(meta)] = meta
        write_uberblock(
            buf,
            l_off,
            slot=txg % UBERBLOCK_SLOTS,
            magic=UBERBLOCK_MAGIC,
            txg=txg,
            guid_sum=profile.synthetic_guid,
            payload_sha256=digest,
            flags=UB_FLAG_VALID,
        )
    buf[PAYLOAD_OFFSET : PAYLOAD_OFFSET + PAYLOAD_SIZE] = payload
    path.write_bytes(buf)
    return digest


def scan_valid_uberblocks(data: bytes) -> list[dict[str, Any]]:
    """Return all valid uberblocks across L0..L3 whose payload hash verifies."""
    if len(data) < IMAGE_SIZE:
        return []
    payload = data[PAYLOAD_OFFSET : PAYLOAD_OFFSET + PAYLOAD_SIZE]
    actual_sha = hashlib.sha256(payload).digest()
    valid: list[dict[str, Any]] = []
    for l_idx, l_off in enumerate(label_offsets(len(data))):
        for slot in range(UBERBLOCK_SLOTS):
            off = l_off + UBERBLOCK_ARRAY_OFFSET + slot * UBERBLOCK_SLOT_SIZE
            magic, version, txg, guid_sum, ts, exp_sha, flags = UB_STRUCT.unpack_from(data, off)
            if magic != UBERBLOCK_MAGIC or version != ZFS_SPA_VERSION or txg == 0:
                continue
            if flags != UB_FLAG_VALID:
                continue
            if exp_sha == actual_sha:
                valid.append(
                    {
                        "label": l_idx,
                        "slot": slot,
                        "txg": txg,
                        "guid_sum": guid_sum,
                        "timestamp": ts,
                        "sha256": exp_sha.hex(),
                    }
                )
    return valid


def find_committed_uberblock(data: bytes) -> dict[str, Any] | None:
    """Return the highest-TXG intact uberblock whose payload digest matches."""
    candidates = scan_valid_uberblocks(data)
    if not candidates:
        return None
    return max(candidates, key=lambda c: (c["txg"], c["timestamp"]))


def detect_existing_zpool_label(data: bytes) -> dict[str, Any] | None:
    """Detect any planted OpenZFS uberblock magic or synthetic pool label metadata."""
    if len(data) < LABEL_SIZE:
        return None
    for l_idx, l_off in enumerate(label_offsets(len(data)) if len(data) >= IMAGE_SIZE else (0,)):
        meta = unpack_label_meta(data[l_off : l_off + LABEL_META_STRUCT.size])
        if meta is not None:
            return {"label": l_idx, "source": "label-meta", **meta}
        for slot in range(UBERBLOCK_SLOTS):
            off = l_off + UBERBLOCK_ARRAY_OFFSET + slot * UBERBLOCK_SLOT_SIZE
            if off + UB_STRUCT.size <= len(data):
                (magic,) = struct.unpack_from("<Q", data, off)
                if magic == UBERBLOCK_MAGIC:
                    return {"label": l_idx, "source": "uberblock-magic", "slot": slot}
    return None


def check_installer_target_allowed(
    image_path: str,
    *,
    expected_serial: str,
    actual_serial: str,
    expected_wwn: str,
    actual_wwn: str,
    data: bytes,
) -> tuple[bool, str]:
    """Fail-closed installer anti-clobber check against path, label, and identity."""
    try:
        validate_ephemeral_workspace(image_path)
    except SafetyError as exc:
        return False, str(exc)
    if expected_serial != actual_serial:
        return False, "refuse:serial-mismatch"
    if expected_wwn != actual_wwn:
        return False, "refuse:wwn-mismatch"
    detected = detect_existing_zpool_label(data)
    if detected is not None:
        return False, "refuse:existing-zpool-label"
    return True, "allow:blank-verified-scratch"


def verify_and_heal_mirror(leg_a: bytearray, leg_b: bytearray) -> tuple[str, int]:
    """Verify 2-way synthetic mirror legs and heal a single corrupted leg from its peer.

    Returns `(outcome, healed_bytes)`. Fails closed with `unrecoverable:both-legs-corrupt`
    if neither leg satisfies a valid uberblock payload digest.
    """
    ub_a = find_committed_uberblock(bytes(leg_a))
    ub_b = find_committed_uberblock(bytes(leg_b))
    if ub_a is None and ub_b is None:
        return "unrecoverable:both-legs-corrupt", 0
    if ub_a is not None and ub_b is not None:
        if leg_a == leg_b:
            return "clean:mirror-in-sync", 0
        # Divergent valid legs must not silently pick a loser.
        if ub_a["txg"] == ub_b["txg"] and ub_a["sha256"] != ub_b["sha256"]:
            return "unrecoverable:split-brain-mirror", 0
    src = leg_b if ub_a is None else leg_a
    dst = leg_a if ub_a is None else leg_b
    repaired = sum(1 for x, y in zip(src, dst) if x != y)
    dst[:] = src
    post = find_committed_uberblock(bytes(dst))
    if post is None:
        return "unrecoverable:post-heal-verify-failed", 0
    return ("healed:leg-a-from-leg-b" if ub_a is None else "healed:leg-b-from-leg-a"), repaired


def _parse_payload_doc(data: bytes) -> dict[str, Any]:
    raw = data[PAYLOAD_OFFSET : PAYLOAD_OFFSET + PAYLOAD_SIZE]
    end = raw.index(b"}") + 1
    return json.loads(raw[:end].decode("utf-8"))


def stage_agents_replica(work_dir: Path, seed: int) -> dict[str, Any]:
    img = work_dir / "agents-synth.img"
    digest = create_vdev_image(img, AGENTS_PROFILE, txg=100, seed=seed)
    data = img.read_bytes()
    doc = _parse_payload_doc(data)
    ub = find_committed_uberblock(data)
    ok = (
        doc["pool"] == "agents"
        and doc["feature_count"] == 18
        and set(doc["features"]) == set(AGENTS_FEATURES)
        and doc["large_dnode"] is False
        and doc["ashift"] == 12
        and ub is not None
        and ub["txg"] == 100
        and ub["sha256"] == digest.hex()
        and len(scan_valid_uberblocks(data)) == 4
    )
    return {
        "name": "agents_18_feature_replica",
        "status": "pass" if ok else "fail",
        "feature_count": doc["feature_count"],
        "txg": ub["txg"] if ub else None,
        "valid_labels": len(scan_valid_uberblocks(data)),
        "for_write_sensitive_count": sum(1 for f in AGENTS_FEATURES if f in FOR_WRITE_SENSITIVE_FEATURES),
    }


def stage_rpool_mirror_replica(work_dir: Path, seed: int) -> dict[str, Any]:
    leg_a = work_dir / "rpool-leg-a.img"
    leg_b = work_dir / "rpool-leg-b.img"
    digest_a = create_vdev_image(leg_a, RPOOL_PROFILE, txg=200, seed=seed)
    digest_b = create_vdev_image(leg_b, RPOOL_PROFILE, txg=200, seed=seed)
    data_a = leg_a.read_bytes()
    data_b = leg_b.read_bytes()
    doc = _parse_payload_doc(data_a)
    ok = (
        digest_a == digest_b
        and data_a == data_b
        and doc["pool"] == "rpool"
        and doc["feature_count"] == 19
        and set(doc["features"]) == set(RPOOL_FEATURES)
        and doc["large_dnode"] is True
        and doc["zle_zvol"] is True
        and doc["brt_clone_ref"] is True
        and doc["zilsaxattr"] is True
        and len(scan_valid_uberblocks(data_a)) == 4
        and len(scan_valid_uberblocks(data_b)) == 4
    )
    return {
        "name": "rpool_19_feature_mirror_replica",
        "status": "pass" if ok else "fail",
        "feature_count": doc["feature_count"],
        "large_dnode": doc["large_dnode"],
        "zle_zvol": doc["zle_zvol"],
        "valid_labels_total": len(scan_valid_uberblocks(data_a)) + len(scan_valid_uberblocks(data_b)),
        "for_write_sensitive_count": sum(1 for f in RPOOL_FEATURES if f in FOR_WRITE_SENSITIVE_FEATURES),
    }


def stage_torn_write_replay(work_dir: Path, seed: int) -> dict[str, Any]:
    img = work_dir / "torn-replay.img"
    good_txg = 42
    torn_txg = 43
    good_digest = create_vdev_image(img, RPOOL_PROFILE, txg=good_txg, seed=seed)
    buf = bytearray(img.read_bytes())
    # Simulate mid-TXG crash: write TXG 43 uberblocks into L0/L1 with torn flag and mismatched hash.
    torn_payload_digest = hashlib.sha256(b"partial-uncommitted-txg-43").digest()
    l0, l1, _, _ = label_offsets(len(buf))
    write_uberblock(
        buf,
        l0,
        slot=torn_txg % UBERBLOCK_SLOTS,
        magic=UBERBLOCK_MAGIC,
        txg=torn_txg,
        guid_sum=RPOOL_PROFILE.synthetic_guid,
        payload_sha256=torn_payload_digest,
        flags=UB_FLAG_TORN,
    )
    # Also write a non-torn-flagged TXG 43 whose payload hash mismatches committed payload.
    write_uberblock(
        buf,
        l1,
        slot=torn_txg % UBERBLOCK_SLOTS,
        magic=UBERBLOCK_MAGIC,
        txg=torn_txg,
        guid_sum=RPOOL_PROFILE.synthetic_guid,
        payload_sha256=torn_payload_digest,
        flags=UB_FLAG_VALID,
    )
    img.write_bytes(buf)
    recovered = find_committed_uberblock(img.read_bytes())
    ok = (
        recovered is not None
        and recovered["txg"] == good_txg
        and recovered["sha256"] == good_digest.hex()
    )
    return {
        "name": "torn_write_crash_replay",
        "status": "pass" if ok else "fail",
        "committed_txg": good_txg,
        "injected_torn_txg": torn_txg,
        "recovered_txg": recovered["txg"] if recovered else None,
    }


def stage_mirror_bitrot_heal(work_dir: Path, seed: int) -> dict[str, Any]:
    leg_a = bytearray((work_dir / "rpool-leg-a.img").read_bytes())
    leg_b = bytearray((work_dir / "rpool-leg-b.img").read_bytes())
    rng = random.Random(seed ^ 0xB17B07)
    flip_offset = PAYLOAD_OFFSET + rng.randrange(512, PAYLOAD_SIZE - 64)
    leg_a[flip_offset] ^= 0xA5
    leg_a[flip_offset + 7] ^= 0x3C
    before_a = find_committed_uberblock(bytes(leg_a))
    outcome, repaired = verify_and_heal_mirror(leg_a, leg_b)
    after_a = find_committed_uberblock(bytes(leg_a))
    ok = (
        before_a is None
        and outcome == "healed:leg-a-from-leg-b"
        and repaired == 2
        and after_a is not None
        and leg_a == leg_b
    )
    return {
        "name": "mirror_bitrot_single_leg_heal",
        "status": "pass" if ok else "fail",
        "outcome": outcome,
        "flipped_offset": flip_offset,
        "repaired_bytes": repaired,
    }


def stage_mirror_double_fault(work_dir: Path, seed: int) -> dict[str, Any]:
    leg_a = bytearray((work_dir / "rpool-leg-a.img").read_bytes())
    leg_b = bytearray((work_dir / "rpool-leg-b.img").read_bytes())
    rng = random.Random(seed ^ 0xD0B1EF)
    off = PAYLOAD_OFFSET + rng.randrange(512, PAYLOAD_SIZE - 64)
    leg_a[off] ^= 0xFF
    leg_b[off] ^= 0x55
    outcome, repaired = verify_and_heal_mirror(leg_a, leg_b)
    ok = outcome == "unrecoverable:both-legs-corrupt" and repaired == 0
    return {
        "name": "mirror_double_fault_refusal",
        "status": "pass" if ok else "fail",
        "outcome": outcome,
        "repaired_bytes": repaired,
    }


def stage_anti_clobber_label(work_dir: Path) -> dict[str, Any]:
    agents_bytes = (work_dir / "agents-synth.img").read_bytes()
    rpool_bytes = (work_dir / "rpool-leg-a.img").read_bytes()
    blank = bytes(IMAGE_SIZE)
    ok_a, reason_a = check_installer_target_allowed(
        str(work_dir / "agents-synth.img"),
        expected_serial=AGENTS_PROFILE.expected_serial,
        actual_serial=AGENTS_PROFILE.expected_serial,
        expected_wwn=AGENTS_PROFILE.expected_wwn,
        actual_wwn=AGENTS_PROFILE.expected_wwn,
        data=agents_bytes,
    )
    ok_r, reason_r = check_installer_target_allowed(
        str(work_dir / "rpool-leg-a.img"),
        expected_serial=RPOOL_PROFILE.expected_serial,
        actual_serial=RPOOL_PROFILE.expected_serial,
        expected_wwn=RPOOL_PROFILE.expected_wwn,
        actual_wwn=RPOOL_PROFILE.expected_wwn,
        data=rpool_bytes,
    )
    ok_blank, reason_blank = check_installer_target_allowed(
        str(work_dir / "blank-scratch.img"),
        expected_serial="SYNTH-SCRATCH-99",
        actual_serial="SYNTH-SCRATCH-99",
        expected_wwn="eui.0000000000000099",
        actual_wwn="eui.0000000000000099",
        data=blank,
    )
    ok = (
        (not ok_a and reason_a == "refuse:existing-zpool-label")
        and (not ok_r and reason_r == "refuse:existing-zpool-label")
        and (ok_blank and reason_blank == "allow:blank-verified-scratch")
    )
    return {
        "name": "anti_clobber_planted_label",
        "status": "pass" if ok else "fail",
        "agents_reason": reason_a,
        "rpool_reason": reason_r,
        "blank_reason": reason_blank,
    }


def stage_anti_clobber_identity(work_dir: Path) -> dict[str, Any]:
    blank = bytes(IMAGE_SIZE)
    s_ok, s_reason = check_installer_target_allowed(
        str(work_dir / "scratch.img"),
        expected_serial="SYNTH-EXPECT-1",
        actual_serial="SYNTH-ACTUAL-2",
        expected_wwn="eui.0000000000000011",
        actual_wwn="eui.0000000000000011",
        data=blank,
    )
    w_ok, w_reason = check_installer_target_allowed(
        str(work_dir / "scratch.img"),
        expected_serial="SYNTH-EXPECT-1",
        actual_serial="SYNTH-EXPECT-1",
        expected_wwn="eui.0000000000000011",
        actual_wwn="eui.0000000000000022",
        data=blank,
    )
    p_ok, p_reason = check_installer_target_allowed(
        "/dev/nvme0n1p2",
        expected_serial="SYNTH-EXPECT-1",
        actual_serial="SYNTH-EXPECT-1",
        expected_wwn="eui.0000000000000011",
        actual_wwn="eui.0000000000000011",
        data=blank,
    )
    ok = (
        (not s_ok and s_reason == "refuse:serial-mismatch")
        and (not w_ok and w_reason == "refuse:wwn-mismatch")
        and (not p_ok and p_reason.startswith("refuse:protected-device-path:"))
    )
    return {
        "name": "anti_clobber_serial_wwn_mismatch",
        "status": "pass" if ok else "fail",
        "serial_reason": s_reason,
        "wwn_reason": w_reason,
        "protected_path_reason": p_reason,
    }


def stage_openzfs_hook(
    *,
    enable_openzfs: bool,
    openzfs_image: str | None,
) -> dict[str, Any]:
    zdb_bin = shutil.which("zdb")
    zpool_bin = shutil.which("zpool")
    if not enable_openzfs:
        return {
            "name": "openzfs_live_hook",
            "status": "skip",
            "skip_reason": "skipped:not-requested",
            "zdb_present": zdb_bin is not None,
            "zpool_present": zpool_bin is not None,
        }
    if zdb_bin is None or zpool_bin is None:
        return {
            "name": "openzfs_live_hook",
            "status": "skip",
            "skip_reason": "skipped:no-zfs-tools",
            "zdb_present": zdb_bin is not None,
            "zpool_present": zpool_bin is not None,
        }
    if not openzfs_image:
        return {
            "name": "openzfs_live_hook",
            "status": "skip",
            "skip_reason": "skipped:no-openzfs-image",
            "zdb_present": True,
            "zpool_present": True,
        }
    safe_img = validate_ephemeral_workspace(openzfs_image)
    if not safe_img.is_file():
        return {
            "name": "openzfs_live_hook",
            "status": "fail",
            "error": f"openzfs image missing: {safe_img}",
        }
    # Strictly read-only label inspection against a validated non-device file image.
    proc = subprocess.run(
        [zdb_bin, "-l", str(safe_img)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return {
        "name": "openzfs_live_hook",
        "status": "pass" if proc.returncode == 0 else "fail",
        "command": "zdb -l <ephemeral-image>",
        "returncode": proc.returncode,
    }


def _summarize(stages: list[dict[str, Any]]) -> dict[str, Any]:
    passed = sum(1 for s in stages if s["status"] == "pass")
    failed = sum(1 for s in stages if s["status"] == "fail")
    skipped = sum(1 for s in stages if s["status"] == "skip")
    if failed:
        verdict = "fail"
        exit_code = 1
    elif skipped:
        verdict = "incomplete"
        exit_code = 2
    else:
        verdict = "pass"
        exit_code = 0
    return {
        "schema": SCHEMA,
        "accounting_ok": (passed + failed + skipped) == len(stages),
        "total": len(stages),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "overall": {
            "verdict": verdict,
            "exit_code": exit_code,
        },
        "stages": stages,
    }


def run_suite(
    *,
    work_dir: Path | None = None,
    seed: int = 26078,
    enable_openzfs: bool = False,
    openzfs_image: str | None = None,
) -> dict[str, Any]:
    cleanup_dir: tempfile.TemporaryDirectory[str] | None = None
    if work_dir is None:
        cleanup_dir = tempfile.TemporaryDirectory(prefix="elysian-zfs-torture.")
        active_dir = Path(cleanup_dir.name)
    else:
        active_dir = validate_ephemeral_workspace(str(work_dir))
        active_dir.mkdir(parents=True, exist_ok=True)
    try:
        stages = [
            stage_agents_replica(active_dir, seed),
            stage_rpool_mirror_replica(active_dir, seed),
            stage_torn_write_replay(active_dir, seed),
            stage_mirror_bitrot_heal(active_dir, seed),
            stage_mirror_double_fault(active_dir, seed),
            stage_anti_clobber_label(active_dir),
            stage_anti_clobber_identity(active_dir),
            stage_openzfs_hook(enable_openzfs=enable_openzfs, openzfs_image=openzfs_image),
        ]
        return _summarize(stages)
    finally:
        if cleanup_dir is not None:
            cleanup_dir.cleanup()


def validate_report(report: Any) -> list[str]:
    """Fail-closed schema and accounting validator for `elysian-zfs-torture/v1`."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report must be a dict"]
    if report.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be true")
    stages = report.get("stages")
    if not isinstance(stages, list):
        errors.append("stages must be a list")
        return errors
    passed = 0
    failed = 0
    skipped = 0
    for idx, entry in enumerate(stages):
        if not isinstance(entry, dict):
            errors.append(f"stage[{idx}] must be a dict")
            continue
        status = entry.get("status")
        if status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        elif status == "skip":
            reason = entry.get("skip_reason")
            if not isinstance(reason, str) or not reason.startswith("skipped:") or len(reason) <= 8:
                errors.append(f"stage[{idx}] skip requires non-empty skipped:<reason>")
            skipped += 1
        else:
            errors.append(f"stage[{idx}] invalid status: {status!r}")
    if report.get("total") != len(stages):
        errors.append("total mismatch")
    if (passed, failed, skipped) != (
        report.get("passed"),
        report.get("failed"),
        report.get("skipped"),
    ):
        errors.append("stage count mismatch")
    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be a dict")
    else:
        exp_verdict = "fail" if failed else ("incomplete" if skipped else "pass")
        exp_exit = 1 if failed else (2 if skipped else 0)
        if overall.get("verdict") != exp_verdict:
            errors.append(f"overall.verdict mismatch: expected {exp_verdict!r}")
        if type(overall.get("exit_code")) is not int or overall.get("exit_code") != exp_exit:
            errors.append(f"overall.exit_code mismatch: expected {exp_exit}")
    return errors


def _write_json(out_path: str | None, payload: dict[str, Any]) -> None:
    text = json.dumps(payload, indent=2) + "\n"
    if out_path is not None:
        safe = validate_ephemeral_workspace(out_path)
        safe.parent.mkdir(parents=True, exist_ok=True)
        safe.write_text(text, encoding="utf-8")
    sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="elysian-zfs-torture")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    sub.add_parser("self-test")
    run_p = sub.add_parser("run")
    run_p.add_argument("--work-dir", default=None)
    run_p.add_argument("--seed", type=int, default=26078)
    run_p.add_argument("--enable-openzfs", action="store_true")
    run_p.add_argument("--openzfs-image", default=None)
    run_p.add_argument("--out", default=None)
    val_p = sub.add_parser("validate")
    val_p.add_argument("--report", required=True)
    args = parser.parse_args(argv)

    if args.cmd == "plan":
        out = {
            "schema": SCHEMA,
            "planned": len(PLAN_STAGES),
            "stages": list(PLAN_STAGES),
            "agents_feature_count": len(AGENTS_FEATURES),
            "rpool_feature_count": len(RPOOL_FEATURES),
            "for_write_sensitive_features": list(FOR_WRITE_SENSITIVE_FEATURES),
            "accounting_ok": True,
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return 0

    if args.cmd == "self-test":
        report = run_suite(seed=26078, enable_openzfs=False)
        errs = validate_report(report)
        if errs or report["failed"] != 0:
            sys.stdout.write(json.dumps({"report": report, "errors": errs}, indent=2) + "\n")
            return 1
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0

    if args.cmd == "run":
        try:
            wd = Path(args.work_dir) if args.work_dir is not None else None
            report = run_suite(
                work_dir=wd,
                seed=args.seed,
                enable_openzfs=args.enable_openzfs,
                openzfs_image=args.openzfs_image,
            )
            _write_json(args.out, report)
            return int(report["overall"]["exit_code"])
        except SafetyError as exc:
            err = {
                "schema": SCHEMA,
                "error": str(exc),
                "overall": {"verdict": "fail", "exit_code": 1},
            }
            sys.stdout.write(json.dumps(err, indent=2) + "\n")
            return 1

    if args.cmd == "validate":
        with open(args.report, "r", encoding="utf-8") as f:
            report = json.load(f)
        errs = validate_report(report)
        sys.stdout.write(json.dumps({"errors": errs, "ok": not errs}, indent=2) + "\n")
        return 0 if not errs else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
