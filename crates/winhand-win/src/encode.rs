//! Pure-Rust BGRA frame encoding (`jpeg-encoder 0.7.1`, `png 0.18.1`) and blank-frame
//! validation.

use winhand_proto::protocol::ImageFormat;
use jpeg_encoder::{ColorType as JpegColorType, Encoder as JpegEncoder};

/// Encode an `width x height` tightly packed BGRA8 buffer into JPEG or PNG bytes.
pub fn encode_bgra(
    bgra: &[u8],
    width: u32,
    height: u32,
    format: ImageFormat,
    quality: u8,
) -> Result<Vec<u8>, String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "frame dimensions overflow".to_string())?;
    if width == 0 || height == 0 || bgra.len() < expected {
        return Err(format!(
            "invalid BGRA frame: {}x{} (got {} bytes, need {})",
            width,
            height,
            bgra.len(),
            expected
        ));
    }

    match format {
        ImageFormat::Jpeg => {
            let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
            for px in bgra[..expected].as_chunks::<4>().0 {
                rgb.push(px[2]); // R
                rgb.push(px[1]); // G
                rgb.push(px[0]); // B
            }
            let mut out = Vec::with_capacity(expected / 8);
            let q = quality.clamp(1, 100);
            let encoder = JpegEncoder::new(&mut out, q);
            let w16 = u16::try_from(width).map_err(|_| format!("width {width} exceeds u16"))?;
            let h16 = u16::try_from(height).map_err(|_| format!("height {height} exceeds u16"))?;
            encoder
                .encode(&rgb, w16, h16, JpegColorType::Rgb)
                .map_err(|e| format!("jpeg encode failed: {e}"))?;
            Ok(out)
        }
        ImageFormat::Png => {
            let mut rgba = Vec::with_capacity(expected);
            for px in bgra[..expected].as_chunks::<4>().0 {
                rgba.push(px[2]); // R
                rgba.push(px[1]); // G
                rgba.push(px[0]); // B
                rgba.push(255); // opaque A
            }
            let mut out = Vec::with_capacity(expected / 4);
            {
                let mut encoder = png::Encoder::new(&mut out, width, height);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                encoder.set_compression(png::Compression::Fast);
                let mut writer = encoder
                    .write_header()
                    .map_err(|e| format!("png header failed: {e}"))?;
                writer
                    .write_image_data(&rgba)
                    .map_err(|e| format!("png write failed: {e}"))?;
            }
            Ok(out)
        }
    }
}

/// Detect silently blank/all-zero BGRA frames (e.g. protected `WDA_EXCLUDEFROMCAPTURE` or failed
/// surface capture) by sampling a deterministic stride across the frame.
#[must_use]
pub fn is_likely_blank_bgra(bgra: &[u8]) -> bool {
    if bgra.len() < 4 {
        return true;
    }
    let pixels = bgra.len() / 4;
    let step = (pixels / 1024).max(1);
    let mut non_zero_rgb = 0usize;
    let mut idx = 0usize;
    while idx < pixels {
        let off = idx * 4;
        if bgra[off] != 0 || bgra[off + 1] != 0 || bgra[off + 2] != 0 {
            non_zero_rgb += 1;
            if non_zero_rgb >= 4 {
                return false;
            }
        }
        idx += step;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_bgra_to_valid_jpeg_and_png() {
        let mut bgra = vec![0u8; 16 * 16 * 4];
        for (i, px) in bgra.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            px[0] = (i % 255) as u8;
            px[1] = ((i * 3) % 255) as u8;
            px[2] = ((i * 7) % 255) as u8;
            px[3] = 255;
        }
        assert!(!is_likely_blank_bgra(&bgra));

        let jpg = encode_bgra(&bgra, 16, 16, ImageFormat::Jpeg, 80).unwrap();
        assert!(jpg.starts_with(&[0xFF, 0xD8, 0xFF]));

        let png_bytes = encode_bgra(&bgra, 16, 16, ImageFormat::Png, 80).unwrap();
        assert!(png_bytes.starts_with(&[0x89, b'P', b'N', b'G']));
    }

    #[test]
    fn detects_all_black_blank_frames() {
        let black = vec![0u8; 64 * 64 * 4];
        assert!(is_likely_blank_bgra(&black));
    }
}
