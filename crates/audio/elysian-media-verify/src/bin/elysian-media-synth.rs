//! Deterministic CC0 WAV and raw YUV420P media generator for E2E pipeline tests.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use elysian_media_verify::synth::{
    DEFAULT_CC0_FIXTURE, encode_wav_i16, generate_yuv420p_frame, synthesize_harmonic_pcm_i16,
};

fn usage() -> &'static str {
    "usage: elysian-media-synth --out-dir DIR [--duration-ms MS] [--width W] [--height H] [--fps FPS]"
}

fn parse_u32(val: &str, name: &str) -> Result<u32, String> {
    val.parse::<u32>()
        .map_err(|_| format!("invalid {name}: {val}"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let mut out_dir: Option<String> = None;
    let mut duration_ms: u32 = DEFAULT_CC0_FIXTURE.duration_ms;
    let mut width: u32 = 1920;
    let mut height: u32 = 1080;
    let mut fps: u32 = 30;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                out_dir = args.get(i).cloned();
            }
            "--duration-ms" => {
                i += 1;
                duration_ms = parse_u32(
                    args.get(i).ok_or_else(|| usage().to_owned())?,
                    "duration-ms",
                )?;
            }
            "--width" => {
                i += 1;
                width = parse_u32(args.get(i).ok_or_else(|| usage().to_owned())?, "width")?;
            }
            "--height" => {
                i += 1;
                height = parse_u32(args.get(i).ok_or_else(|| usage().to_owned())?, "height")?;
            }
            "--fps" => {
                i += 1;
                fps = parse_u32(args.get(i).ok_or_else(|| usage().to_owned())?, "fps")?;
            }
            _ => return Err(usage().to_owned()),
        }
        i += 1;
    }

    let dir = out_dir.ok_or_else(|| usage().to_owned())?;
    let out = Path::new(&dir);
    fs::create_dir_all(out).map_err(|e| format!("create_dir_all failed: {e}"))?;

    for (name, rate, ch) in [
        ("cc0_48k_stereo.wav", 48_000u32, 2u8),
        ("cc0_44k1_stereo.wav", 44_100u32, 2u8),
        ("cc0_48k_51.wav", 48_000u32, 6u8),
    ] {
        let pcm = synthesize_harmonic_pcm_i16(rate, ch, duration_ms)
            .map_err(|e| format!("synth {name}: {e:?}"))?;
        let wav = encode_wav_i16(rate, ch, &pcm).map_err(|e| format!("wav {name}: {e:?}"))?;
        fs::write(out.join(name), wav).map_err(|e| format!("write {name}: {e}"))?;
    }

    let frame_count = ((u64::from(duration_ms) * u64::from(fps)) / 1000).max(1) as u32;
    let mut raw = Vec::new();
    for idx in 0..frame_count {
        raw.extend_from_slice(&generate_yuv420p_frame(
            width as usize,
            height as usize,
            idx,
        ));
    }
    fs::write(out.join("cc0_bars_tc.yuv"), raw).map_err(|e| format!("write yuv: {e}"))?;
    println!(
        "{{\"fixture\":\"{}\",\"license\":\"{}\",\"duration_ms\":{},\"width\":{},\"height\":{},\"fps\":{},\"frames\":{}}}",
        DEFAULT_CC0_FIXTURE.name,
        DEFAULT_CC0_FIXTURE.license,
        duration_ms,
        width,
        height,
        fps,
        frame_count
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
