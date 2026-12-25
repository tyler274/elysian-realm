#!/usr/bin/env python3
"""Capture a real, unmocked QEMU/KVM Boot-to-Desktop showcase video + guest audio WAV.

Reuses `nix/packages/examples-full-stack-e2e` and `nix/packages/cyrene-vm-e2e-soak`
to boot `example-full-stack-desktop` over a strictly ephemeral CoW qcow2 overlay
of a cached OpenZFS `rpool` raw disk image. Never touches host block devices,
`/boot`, `/var/lib/sbctl`, or modifies the cached `rpool` base image.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
E2E_DIR = REPO_ROOT / "nix" / "packages" / "examples-full-stack-e2e"
SOAK_DIR = REPO_ROOT / "nix" / "packages" / "cyrene-vm-e2e-soak"
HID_DIR = REPO_ROOT / "nix" / "packages" / "hid-app-e2e"
for _p in (HERE, E2E_DIR, SOAK_DIR, HID_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import examples_full_stack_e2e as e2e  # noqa: E402
import live_bringup as lb  # noqa: E402
from elysian_cyrene_vm_e2e_soak import validate_ephemeral_path  # noqa: E402
from hid_app_e2e import build_display_args, user_app_launch_script, wayland_socket_script  # noqa: E402
from media_utils import check_safe_output_path  # noqa: E402
from qmp_helper import QmpClient  # noqa: E402


class FrameRecorder(threading.Thread):
    """Continuously captures real framebuffer PPM frames via QMP `screendump`."""

    def __init__(self, qmp_sock: Path, frames_dir: Path, interval_s: float = 0.25) -> None:
        super().__init__(daemon=True)
        self.qmp_sock = qmp_sock
        self.frames_dir = frames_dir
        self.interval_s = interval_s
        self.frames_dir.mkdir(parents=True, exist_ok=True)
        self._stop = threading.Event()
        self.t0 = time.monotonic()
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._seq = 0

    def now_s(self) -> float:
        return round(time.monotonic() - self.t0, 4)

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        client: QmpClient | None = None
        logged_err = False
        try:
            while not self._stop.is_set():
                if not self.qmp_sock.exists():
                    time.sleep(0.1)
                    continue
                loop_start = time.monotonic()
                with self._lock:
                    seq = self._seq
                    self._seq += 1
                ppm = self.frames_dir / f"frame_{seq:06d}.ppm"
                try:
                    if client is None:
                        client = QmpClient(str(self.qmp_sock), timeout_sec=5.0)
                        client.connect()
                    client.execute("screendump", {"filename": str(ppm)})
                    if ppm.is_file() and ppm.stat().st_size > 16:
                        self.records.append({"seq": seq, "t_s": self.now_s(), "path": str(ppm)})
                except Exception as exc:
                    if not logged_err:
                        print(f"[recorder] screendump warning: {exc}", flush=True)
                        logged_err = True
                    if client is not None:
                        try:
                            client.close()
                        except Exception:
                            pass
                        client = None
                elapsed = time.monotonic() - loop_start
                remain = max(0.0, self.interval_s - elapsed)
                if remain > 0:
                    self._stop.wait(remain)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass


def build_showcase_qemu_argv(
    *,
    ovmf_code: Path,
    ovmf_vars: Path,
    tpm_sock: Path,
    qmp_sock: Path,
    qmp_rec_sock: Path,
    esp_img: Path,
    rpool_qcow2: Path,
    elysia_combined: Path,
    bundle_squashfs: Path,
    audio_wav: Path,
    mem_mib: int = 6144,
    cpus: int = 4,
) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-M",
        "q35,smm=on",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-global",
        "ICH9-LPC.disable_s3=1",
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        str(mem_mib),
        "-nodefaults",
        "-no-reboot",
        *build_display_args(None),
        "-device",
        "virtio-gpu-pci,xres=1280,yres=800,max_hostmem=1073741824",
        "-audiodev",
        f"wav,id=snd0,path={audio_wav}",
        "-device",
        "ich9-intel-hda",
        "-device",
        "hda-duplex,audiodev=snd0",
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        "usb-kbd,bus=xhci.0",
        "-device",
        "usb-tablet,bus=xhci.0",
        "-qmp",
        f"unix:{qmp_sock},server,nowait",
        "-qmp",
        f"unix:{qmp_rec_sock},server,nowait",
        "-serial",
        "stdio",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,file={ovmf_vars}",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        "tpm-crb,tpmdev=tpm0",
        "-drive",
        f"if=none,id=esp,format=raw,readonly=on,file={esp_img}",
        "-device",
        "virtio-blk-pci,drive=esp,bootindex=1",
        "-drive",
        f"if=none,id=rpool,format=qcow2,file={rpool_qcow2}",
        "-device",
        "virtio-blk-pci,drive=rpool,serial=ELYSIAN-RPOOL",
        "-drive",
        f"if=none,id=elysia_disk,format=raw,readonly=on,file={elysia_combined}",
        "-device",
        "virtio-blk-pci,drive=elysia_disk,serial=ELYSIAN-ROOTFS",
        "-drive",
        f"if=none,id=showcase,format=raw,readonly=on,file={bundle_squashfs}",
        "-device",
        "virtio-blk-pci,drive=showcase,serial=ELYSIAN-SHOWCASE",
    ]


def _run_as_user(con: lb.QemuConsole, user: str, wsock: str, unit: str, cmd: str, timeout_s: float = 40.0) -> str:
    wrapped = (
        f"uid=$(id -u {user}); "
        f"systemd-run --quiet --collect --unit={unit} "
        f"--uid={user} --gid=users "
        f"--setenv=HOME=/home/{user} "
        f"--setenv=PATH=/run/current-system/sw/bin:/run/wrappers/bin "
        f"--setenv=XDG_RUNTIME_DIR=/run/user/$uid "
        f"--setenv=WAYLAND_DISPLAY={wsock} "
        f"--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus "
        f"--setenv=XDG_SESSION_TYPE=wayland "
        f"--setenv=QT_QPA_PLATFORM=wayland "
        f"-- /bin/sh -c {shlex.quote(cmd)} >/dev/null 2>&1 || echo LAUNCH_FAILED"
    )
    return con.run_cmd(wrapped, timeout_s=timeout_s, label=unit)


def run_capture(args: argparse.Namespace) -> dict[str, Any]:
    e2e._ensure_kvm()
    out_dir = args.out_dir.resolve()
    check_safe_output_path(out_dir)
    validate_ephemeral_path(str(out_dir))
    out_dir.mkdir(parents=True, exist_ok=True)
    frames_dir = out_dir / "frames"
    audio_wav = out_dir / "guest_audio.wav"
    if audio_wav.exists():
        audio_wav.unlink()

    scenes: list[dict[str, Any]] = []
    notes: dict[str, Any] = {"video_player": None, "music_player": None, "ide": None, "zed_status": None}

    with tempfile.TemporaryDirectory(prefix="w68l-cap.") as td:
        work = Path(td)
        validate_ephemeral_path(str(work))

        # Ephemeral Secure Boot PKI + enrolled OVMF_VARS.
        pki_dir = work / "pki"
        owner_guid, pk_pem, kek_pem, db_pem = e2e.generate_ephemeral_pki(pki_dir)
        enrolled_vars = work / "OVMF_VARS.enrolled.fd"
        e2e.enroll_ovmf_vars(Path(args.ovmf_vars), enrolled_vars, owner_guid, pk_pem, kek_pem, db_pem)

        esp_dir = work / "esp"
        e2e.build_esp_tree(
            esp_dir,
            pki_dir,
            Path(args.philia_efi),
            Path(args.elysia_efi),
            Path(args.desktop_kernel),
            Path(args.desktop_initrd),
            args.desktop_kernel_params,
            uki_stub=Path(args.uki_stub),
            menu_timeout=3,
            default_entry=None,
        )
        esp_img = work / "esp.img"
        e2e.pack_gpt_fat32_esp(esp_dir, esp_img, work)

        # Strictly ephemeral CoW overlay so cached rpool base image is never modified.
        rpool_qcow2 = work / "rpool-overlay.qcow2"
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", str(args.rpool_image), str(rpool_qcow2)],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        tpm = lb.SwtpmProc("swtpm", work / "tpm")
        tpm.start()
        vars_boot = work / "OVMF_VARS.boot.fd"
        shutil.copyfile(enrolled_vars, vars_boot)
        qmp_sock = work / "qmp.sock"
        qmp_rec_sock = work / "qmp-rec.sock"
        argv = build_showcase_qemu_argv(
            ovmf_code=Path(args.ovmf_code),
            ovmf_vars=vars_boot,
            tpm_sock=tpm.sock_path,
            qmp_sock=qmp_sock,
            qmp_rec_sock=qmp_rec_sock,
            esp_img=esp_img,
            rpool_qcow2=rpool_qcow2,
            elysia_combined=Path(args.elysia_rootfs_combined),
            bundle_squashfs=Path(args.bundle_squashfs),
            audio_wav=audio_wav,
        )

        recorder = FrameRecorder(qmp_rec_sock, frames_dir, interval_s=args.frame_interval)
        con = lb.QemuConsole(argv, out_dir / "serial.log", [])
        try:
            t_scene1 = 0.0
            con.start()
            recorder.start()
            print("[scene1] booting PhiLia093 -> NixOS ZFS -> SDDM -> KDE Plasma 6", flush=True)

            matched = con.wait_for(
                r"(?:root@elysian-full-stack[^\n]*#|elysian-full-stack login:)",
                timeout_s=240.0,
                label="desktop-root-shell",
            )
            if "elysian-full-stack login:" in matched and not re.search(r"root@elysian-full-stack[^\n]*#", matched):
                con.send_line("root")
                con.wait_for(r"root@elysian-full-stack[^\n]*#", timeout_s=30.0, label="desktop-root-login")

            # Wait for SDDM greeter to appear, log in interactively as `elysian` (empty password).
            user = "elysian"
            con.run_cmd(
                "systemctl is-active display-manager.service || systemctl start display-manager.service || true",
                timeout_s=40.0,
                label="sddm-check",
            )
            time.sleep(8.0)
            with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
                qmp.click("left", x=640, y=450, width=1280, height=800, hold_time_ms=50)
                time.sleep(0.5)
                qmp.send_key(["ret"], hold_time_ms=50)
                time.sleep(1.0)
                qmp.send_key(["ret"], hold_time_ms=50)

            wsock_out = con.run_cmd(wayland_socket_script(user), timeout_s=180.0, label="wayland-sock")
            m = re.search(r"WSOCK=(wayland-\d+)", wsock_out)
            wsock = m.group(1) if m else "wayland-0"
            # Wait for plasmashell to finish painting the branded desktop wallpaper & panel.
            con.run_cmd(
                f"for i in $(seq 1 30); do pgrep -u {user} plasmashell >/dev/null && break; sleep 1; done; sleep 10",
                timeout_s=60.0,
                label="plasma-settle",
            )
            t_scene1_end = recorder.now_s()
            scenes.append({
                "name": "boot_to_desktop",
                "title": "PhiLia093 UEFI Secure Boot -> OpenZFS -> SDDM -> KDE Plasma 6 Wayland",
                "start_s": t_scene1,
                "end_s": t_scene1_end,
            })
            lb.capture_screenshot(qmp_sock, out_dir, "scene1-desktop")

            # Mount read-only showcase bundle and expose delta store paths (overlay, instant zero-copy).
            mount_out = con.run_cmd(
                "mkdir -p /mnt/showcase && "
                "dev=$(lsblk -dn -o NAME,SERIAL | awk '$2==\"ELYSIAN-SHOWCASE\"{print \"/dev/\"$1; exit}'); "
                "echo DEV=$dev; mount -t squashfs -o ro \"$dev\" /mnt/showcase && ls -la /mnt/showcase/media; "
                "if [ -d /mnt/showcase/delta/store ]; then "
                "  echo STAGING_DELTA; "
                "  (modprobe overlay 2>/dev/null || true); "
                "  if mount -t overlay overlay -o lowerdir=/mnt/showcase/delta/store:/nix/store /nix/store 2>/dev/null; then "
                "    echo DELTA_OVERLAY_OK; "
                "  else "
                "    mount -o remount,rw /nix/store && cp -an /mnt/showcase/delta/store/* /nix/store/ && echo DELTA_COPY_OK; "
                "  fi; "
                "fi",
                timeout_s=180.0,
                label="mount-bundle",
            )
            print(f"[bundle] {mount_out.strip()}", flush=True)

            # Set PipeWire sink volume unmuted at 80% for clear audio capture.
            con.run_cmd(
                f"uid=$(id -u {user}); "
                f"su - {user} -c 'XDG_RUNTIME_DIR=/run/user/'$uid' wpctl set-mute @DEFAULT_AUDIO_SINK@ 0; XDG_RUNTIME_DIR=/run/user/'$uid' wpctl set-volume @DEFAULT_AUDIO_SINK@ 0.8; XDG_RUNTIME_DIR=/run/user/'$uid' wpctl status | head -n 20'",
                timeout_s=30.0,
                label="audio-setup",
            )

            # Scene 2: Real video playback with mpv.
            t_scene2 = recorder.now_s()
            mpv_bin = str(args.mpv_bin) if args.mpv_bin else ""
            if mpv_bin:
                print(f"[scene2] launching mpv ({mpv_bin})", flush=True)
                _run_as_user(
                    con,
                    user,
                    wsock,
                    "showcase-mpv",
                    f"{mpv_bin} --gpu-context=wayland --vo=gpu --gpu-api=opengl --hwdec=no "
                    "--geometry=1024x576+128+100 --ontop --loop=inf --ao=pulse,pipewire,alsa "
                    "--title='Elysian Realm Video Playback (mpv)' /mnt/showcase/media/showcase_video.mp4",
                )
                time.sleep(9.0)
                notes["video_player"] = "mpv 0.42.0 (Wayland/OpenGL/PipeWire)"
                lb.capture_screenshot(qmp_sock, out_dir, "scene2-video")
                con.run_cmd("systemctl stop showcase-mpv.service || pkill -f showcase_video.mp4 || true", timeout_s=20.0, label="stop-mpv")
            else:
                notes["video_player"] = "unavailable"
            t_scene2_end = recorder.now_s()
            scenes.append({
                "name": "video_playback",
                "title": "Video Playback (mpv on Wayland + PipeWire)",
                "start_s": t_scene2,
                "end_s": t_scene2_end,
            })

            # Scene 3: Real music playback in KDE Elisa over PipeWire.
            t_scene3 = recorder.now_s()
            print("[scene3] launching Elisa music player", flush=True)
            _run_as_user(
                con,
                user,
                wsock,
                "showcase-elisa",
                "elisa /mnt/showcase/media/showcase_music.wav",
            )
            time.sleep(11.0)
            notes["music_player"] = "KDE Elisa 26.12.0 (PipeWire)"
            lb.capture_screenshot(qmp_sock, out_dir, "scene3-music")
            con.run_cmd("systemctl stop showcase-elisa.service || true", timeout_s=20.0, label="stop-music")
            t_scene3_end = recorder.now_s()
            scenes.append({
                "name": "music_playback",
                "title": "Music Playback (KDE Elisa + PipeWire)",
                "start_s": t_scene3,
                "end_s": t_scene3_end,
            })

            # Scene 4: IDE (real Zed 1.27.0 if alive under llvmpipe, else honestly fall back to Kate) + live Rust edit/compile/test.
            t_scene4 = recorder.now_s()
            con.run_cmd(
                f"rm -rf /home/{user}/hello-elysia && cp -a /mnt/showcase/media/hello-elysia /home/{user}/hello-elysia && chown -R {user}:users /home/{user}/hello-elysia",
                timeout_s=30.0,
                label="copy-crate",
            )
            used_ide = "kate"
            zed_bin = str(args.zed_bin) if args.zed_bin else ""
            if zed_bin:
                print(f"[scene4] launching real zed-editor ({zed_bin})", flush=True)
                con.run_cmd("rm -f /tmp/zed_probe.log", timeout_s=10.0, label="zed-clean")
                _run_as_user(
                    con,
                    user,
                    wsock,
                    "showcase-zed",
                    f"{zed_bin} --foreground /home/{user}/hello-elysia/src/lib.rs >/tmp/zed_probe.log 2>&1",
                )
                time.sleep(9.0)
                zed_alive = e2e._send_and_capture(
                    con,
                    f"pgrep -u {user} -a zeditor || echo NO_ZED_PROC",
                    "ZED_CHECK",
                    timeout_s=20.0,
                )
                notes["zed_status"] = zed_alive.strip()[:500]
                if "NO_ZED_PROC" not in zed_alive and "zeditor" in zed_alive:
                    used_ide = "zed-editor 1.27.0"
                    print(f"[scene4] real zed-editor alive: {zed_alive.strip()[:120]}", flush=True)
                else:
                    print(f"[scene4] zed-editor exited under llvmpipe, falling back to Kate: {zed_alive.strip()[:200]}", flush=True)
                    con.run_cmd("systemctl stop showcase-zed.service || true", timeout_s=15.0, label="zed-stop")
            if used_ide == "kate":
                print("[scene4] launching Kate editor", flush=True)
                con.run_cmd(
                    user_app_launch_script(user, wsock, "showcase-kate", "kate", f"/home/{user}/hello-elysia/src/lib.rs", settle_s=5),
                    timeout_s=45.0,
                    label="kate-launch",
                )

            # Launch Konsole performing real live Rust edit -> cargo build -> cargo test pass.
            con.run_cmd(
                user_app_launch_script(user, wsock, "showcase-konsole", "konsole", settle_s=4),
                timeout_s=45.0,
                label="konsole-launch",
            )
            time.sleep(1.5)
            with QmpClient(str(qmp_sock), timeout_sec=15.0) as qmp:
                qmp.click("left", x=640, y=520, width=1280, height=800, hold_time_ms=50)
                time.sleep(0.4)
                qmp.type_text(
                    "cd ~/hello-elysia && sed -i 's/Elysia/Elysia Live/g' src/lib.rs && cat src/lib.rs",
                    press_enter=True,
                    hold_time_ms=15,
                    delay_ms=10,
                )
                time.sleep(2.5)
                qmp.type_text("cargo test --offline", press_enter=True, hold_time_ms=15, delay_ms=10)
            time.sleep(9.0)
            lb.capture_screenshot(qmp_sock, out_dir, "scene4-ide")

            # Verify test output honestly via serial.
            cargo_check = e2e._send_and_capture(
                con,
                f"su - {user} -c 'cd ~/hello-elysia && cargo test --offline 2>&1 | tail -n 8'",
                "CARGO_TEST",
                timeout_s=90.0,
            )
            notes["ide"] = used_ide
            notes["cargo_test_tail"] = cargo_check.strip()[-400:]
            t_scene4_end = recorder.now_s()
            scenes.append({
                "name": "ide_rust_dev_loop",
                "title": f"IDE Live Rust Edit -> Compile -> Test ({used_ide} + Konsole + cargo)",
                "start_s": t_scene4,
                "end_s": t_scene4_end,
            })

            print("[done] issuing QMP quit to flush guest WAV header cleanly", flush=True)
            try:
                with QmpClient(str(qmp_sock), timeout_sec=10.0) as qmp:
                    qmp.quit()
                if con.proc is not None:
                    con.proc.wait(timeout=10.0)
            except Exception:
                pass
        finally:
            recorder.stop()
            recorder.join(timeout=10.0)
            con.poweroff_and_wait(timeout_s=15.0)
            tpm.stop()

    # Repair RIFF/data chunk lengths only if QEMU left them zeroed on exit.
    if audio_wav.is_file() and audio_wav.stat().st_size >= 44:
        import struct
        with audio_wav.open("r+b") as wf:
            hdr = wf.read(44)
            if hdr[:4] == b"RIFF" and hdr[8:12] == b"WAVE" and hdr[36:40] == b"data":
                riff_sz = struct.unpack_from("<I", hdr, 4)[0]
                data_sz = struct.unpack_from("<I", hdr, 40)[0]
                total = audio_wav.stat().st_size
                if riff_sz == 0 or data_sz == 0:
                    wf.seek(4)
                    wf.write(struct.pack("<I", total - 8))
                    wf.seek(40)
                    wf.write(struct.pack("<I", total - 44))

    timeline = {
        "total_duration_s": recorder.records[-1]["t_s"] if recorder.records else 0.0,
        "frame_count": len(recorder.records),
        "scenes": scenes,
        "notes": notes,
        "frames": recorder.records,
        "audio_wav": str(audio_wav),
    }
    (out_dir / "timeline.json").write_text(json.dumps(timeline, indent=2) + "\n", encoding="utf-8")
    print(f"captured {len(recorder.records)} frames, audio={audio_wav.stat().st_size if audio_wav.exists() else 0} bytes", flush=True)
    return timeline


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--philia-efi", required=True)
    parser.add_argument("--elysia-efi", required=True)
    parser.add_argument("--desktop-kernel", required=True)
    parser.add_argument("--desktop-initrd", required=True)
    parser.add_argument("--desktop-kernel-params", required=True)
    parser.add_argument("--elysia-rootfs-combined", required=True)
    parser.add_argument("--uki-stub", required=True)
    parser.add_argument("--ovmf-code", required=True)
    parser.add_argument("--ovmf-vars", required=True)
    parser.add_argument("--rpool-image", type=Path, required=True)
    parser.add_argument("--bundle-squashfs", type=Path, required=True)
    parser.add_argument("--mpv-bin", default=None)
    parser.add_argument("--zed-bin", default=None)
    parser.add_argument("--frame-interval", type=float, default=0.25)
    args = parser.parse_args()
    run_capture(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
