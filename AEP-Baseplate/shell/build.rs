use std::path::PathBuf;

fn hex_sdf(px: f64, py: f64, radius: f64) -> f64 {
    let ax = px.abs();
    let ay = py.abs();
    let k = 0.866_025_403_784_438_6_f64;
    ay.max(k * ax + 0.5 * ay) - radius * k
}

fn render_bmp_dib_frame(size: u32) -> Vec<u8> {
    let s = size as usize;
    let half = size as f64 / 2.0;
    let outer_r = size as f64 * 0.46;
    let inner_r = size as f64 * 0.31;
    let core_r = size as f64 * 0.16;
    let ss = 4usize;
    let xor_size = s * s * 4;
    let and_stride = size.div_ceil(32) as usize * 4;
    let and_size = and_stride * s;

    let mut frame = Vec::with_capacity(40 + xor_size + and_size);
    frame.extend_from_slice(&40u32.to_le_bytes());
    frame.extend_from_slice(&(size as i32).to_le_bytes());
    frame.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&32u16.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame.extend_from_slice(&((xor_size + and_size) as u32).to_le_bytes());
    frame.extend_from_slice(&[0u8; 16]);

    let mut xor = vec![0u8; xor_size];
    let mut and_mask = vec![0u8; and_size];
    for y in 0..s {
        let dst_y = s - 1 - y;
        for x in 0..s {
            let (mut ra, mut ga, mut ba, mut aa) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
            for sy in 0..ss {
                for sx in 0..ss {
                    let px = (x as f64 + (sx as f64 + 0.5) / ss as f64) - half;
                    let py = (y as f64 + (sy as f64 + 0.5) / ss as f64) - half;
                    if hex_sdf(px, py, outer_r) <= 0.0 {
                        let (r, g, b) = if hex_sdf(px, py, core_r) <= 0.0 {
                            (0xF8 as f64, 0xE5 as f64, 0x6D as f64)
                        } else if hex_sdf(px, py, inner_r) <= 0.0 {
                            (0x06 as f64, 0x06 as f64, 0x0C as f64)
                        } else {
                            (0xD4 as f64, 0xC8 as f64, 0x4A as f64)
                        };
                        ra += r;
                        ga += g;
                        ba += b;
                        aa += 255.0;
                    }
                }
            }
            let d = (dst_y * s + x) * 4;
            let alpha = (aa / (ss * ss) as f64).round() as u8;
            if aa > 0.0 {
                let samples = aa / 255.0;
                xor[d] = (ba / samples).round() as u8;
                xor[d + 1] = (ga / samples).round() as u8;
                xor[d + 2] = (ra / samples).round() as u8;
                xor[d + 3] = alpha;
            }
            if alpha == 0 {
                and_mask[dst_y * and_stride + (x >> 3)] |= 0x80u8 >> (x & 7);
            }
        }
    }
    frame.extend_from_slice(&xor);
    frame.extend_from_slice(&and_mask);
    frame
}

fn ensure_windows_ico() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let ico_path = manifest_dir.join("icons").join("icon.ico");
    if ico_path.is_file() {
        return;
    }
    if let Some(parent) = ico_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let sizes: &[u32] = &[16, 32, 48, 256];
    let frames: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&sz| (sz, render_bmp_dib_frame(sz)))
        .collect();
    let dir_len = 6 + frames.len() * 16;
    let mut out = Vec::with_capacity(dir_len + frames.iter().map(|(_, d)| d.len()).sum::<usize>());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
    let mut offset = dir_len as u32;
    for &(sz, ref data) in &frames {
        let dim = if sz >= 256 { 0u8 } else { sz as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset = offset.saturating_add(data.len() as u32);
    }
    for (_, data) in frames {
        out.extend_from_slice(&data);
    }
    std::fs::write(&ico_path, &out).expect("writing generated Windows shell/icons/icon.ico");
}

fn main() {
    ensure_windows_ico();
    tauri_build::build();
}
