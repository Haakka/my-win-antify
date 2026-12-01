use std::{
    ffi::c_void,
    mem::{size_of, zeroed},
    path::Path,
    ptr,
};

use super::wide;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const PNG_DATA_URL: &str = "data:image/png;base64,";
const CRYPT_STRING_BASE64: u32 = 1;
const CRYPT_STRING_NOCRLF: u32 = 0x4000_0000;
const MAX_ICON_EDGE: usize = 256;

pub(super) fn embedded_icon(path: &Path) -> Option<String> {
    let path = wide(path.as_os_str());
    let mut icon = Icon(0);
    let count = unsafe {
        PrivateExtractIconsW(path.as_ptr(), 0, 48, 48, &mut icon.0, ptr::null_mut(), 1, 0)
    };
    (count == 1).then_some(())?;
    icon.data_url()
}

pub(super) fn shell_icon(path: &Path) -> Option<String> {
    const SHGFI_ICON: u32 = 0x100;
    const SHGFI_LARGEICON: u32 = 0;
    let path = wide(path.as_os_str());
    let mut info: ShellFileInfo = unsafe { zeroed() };
    let result = unsafe {
        SHGetFileInfoW(
            path.as_ptr(),
            0,
            &mut info,
            size_of::<ShellFileInfo>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    let icon = Icon(info.icon);
    (result != 0).then_some(())?;
    icon.data_url()
}

pub(super) fn png_data_url(png: &[u8]) -> Option<String> {
    if !png.starts_with(PNG_SIGNATURE) {
        return None;
    }

    let size = u32::try_from(png.len()).ok()?;
    let flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    let mut chars = 0;
    if unsafe { CryptBinaryToStringA(png.as_ptr(), size, flags, ptr::null_mut(), &mut chars) } == 0
    {
        return None;
    }
    let mut encoded = vec![0; chars as usize];
    if unsafe { CryptBinaryToStringA(png.as_ptr(), size, flags, encoded.as_mut_ptr(), &mut chars) }
        == 0
    {
        return None;
    }
    // On success the returned character count excludes the NUL terminator.
    let mut url = String::from(PNG_DATA_URL);
    url.push_str(std::str::from_utf8(&encoded[..chars as usize]).ok()?);
    Some(url)
}

struct Icon(isize);
struct BitmapHandle(isize);
struct DeviceContext(isize);

impl Drop for Icon {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { DestroyIcon(self.0) };
        }
    }
}

impl Drop for BitmapHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { DeleteObject(self.0) };
        }
    }
}

impl Drop for DeviceContext {
    fn drop(&mut self) {
        unsafe { DeleteDC(self.0) };
    }
}

impl Icon {
    fn data_url(&self) -> Option<String> {
        if self.0 == 0 {
            return None;
        }

        let mut info: IconInfo = unsafe { zeroed() };
        if unsafe { GetIconInfo(self.0, &mut info) } == 0 {
            return None;
        }
        let color = BitmapHandle(info.color);
        let mask = BitmapHandle(info.mask);

        let dc = unsafe { CreateCompatibleDC(0) };
        if dc == 0 {
            return None;
        }
        let dc = DeviceContext(dc);

        let (width, height, mut pixels) = if color.0 != 0 {
            let (width, height) = color.dimensions()?;
            check_icon_dimensions(width, height)?;
            let mut pixels = dc.read_bitmap(&color, width, height, 32)?;
            if pixels.chunks_exact(4).all(|pixel| pixel[3] == 0) {
                if mask.0 != 0 {
                    if mask.dimensions()? != (width, height) {
                        return None;
                    }
                    let bits = dc.read_bitmap(&mask, width, height, 1)?;
                    apply_mask(&mut pixels, &bits, width, height);
                } else {
                    for pixel in pixels.chunks_exact_mut(4) {
                        pixel[3] = 255;
                    }
                }
            }
            (width, height, pixels)
        } else {
            // A monochrome icon stores AND and XOR masks in one double-height bitmap.
            let (width, mask_height) = mask.dimensions()?;
            let height = mask_height / 2;
            check_icon_dimensions(width, height)?;
            if mask_height != height * 2 {
                return None;
            }
            let bits = dc.read_bitmap(&mask, width, mask_height, 1)?;
            let mut pixels = vec![0; width * height * 4];
            for (i, pixel) in pixels.chunks_exact_mut(4).enumerate() {
                let white = mask_bit(&bits, width, i % width, i / width + height);
                pixel[..3].fill(if white { 255 } else { 0 });
            }
            apply_mask(&mut pixels, &bits, width, height);
            (width, height, pixels)
        };

        for pixel in pixels.chunks_exact_mut(4) {
            pixel.swap(0, 2);
        }
        png_data_url(&encode_png(width as u32, height as u32, &pixels))
    }
}

fn check_icon_dimensions(width: usize, height: usize) -> Option<()> {
    (width > 0 && width <= MAX_ICON_EDGE && height > 0 && height <= MAX_ICON_EDGE).then_some(())
}

impl BitmapHandle {
    fn dimensions(&self) -> Option<(usize, usize)> {
        let mut info: Bitmap = unsafe { zeroed() };
        let size = unsafe {
            GetObjectW(
                self.0,
                size_of::<Bitmap>() as i32,
                (&mut info as *mut Bitmap).cast(),
            )
        };
        (size == size_of::<Bitmap>() as i32).then_some(())?;
        Some((info.width.try_into().ok()?, info.height.try_into().ok()?))
    }
}

impl DeviceContext {
    fn read_bitmap(
        &self,
        bitmap: &BitmapHandle,
        width: usize,
        height: usize,
        bit_count: u16,
    ) -> Option<Vec<u8>> {
        const BI_RGB: u32 = 0;
        const DIB_RGB_COLORS: u32 = 0;
        let mut info = BitmapInfo {
            header: BitmapInfoHeader {
                size: size_of::<BitmapInfoHeader>() as u32,
                width: width as i32,
                height: -(height as i32),
                planes: 1,
                bit_count,
                compression: BI_RGB,
                ..Default::default()
            },
            colors: [0x0000_0000, 0x00ff_ffff],
        };
        let stride = (width * usize::from(bit_count)).div_ceil(32) * 4;
        let mut pixels = vec![0; stride * height];
        let lines = unsafe {
            GetDIBits(
                self.0,
                bitmap.0,
                0,
                height as u32,
                pixels.as_mut_ptr().cast(),
                &mut info,
                DIB_RGB_COLORS,
            )
        };
        (lines == height as i32).then_some(pixels)
    }
}

fn mask_bit(mask: &[u8], width: usize, x: usize, y: usize) -> bool {
    let stride = width.div_ceil(32) * 4;
    mask[y * stride + x / 8] & (0x80 >> (x % 8)) != 0
}

fn apply_mask(pixels: &mut [u8], mask: &[u8], width: usize, height: usize) {
    for (y, row) in pixels.chunks_exact_mut(width * 4).take(height).enumerate() {
        for (x, pixel) in row.chunks_exact_mut(4).enumerate() {
            pixel[3] = if mask_bit(mask, width, x, y) { 0 } else { 255 };
        }
    }
}

// Encode 8-bit RGBA with PNG filter 0 and stored DEFLATE blocks. The icons are
// small, so this keeps encoding simple and avoids adding a workspace dependency.
fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(rgba.len() + height as usize);
    for row in rgba.chunks_exact(width as usize * 4) {
        raw.push(0);
        raw.extend_from_slice(row);
    }

    let mut zlib = vec![0x78, 0x01];
    let mut blocks = raw.chunks(u16::MAX as usize).peekable();
    while let Some(block) = blocks.next() {
        zlib.push(u8::from(blocks.peek().is_none()));
        let len = block.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    let (a, b) = raw.iter().fold((1u32, 0u32), |(a, b), &byte| {
        const ADLER_MODULUS: u32 = 65_521;
        let a = (a + u32::from(byte)) % ADLER_MODULUS;
        (a, (b + a) % ADLER_MODULUS)
    });
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut png = PNG_SIGNATURE.to_vec();
    let mut header = [0; 13];
    header[..4].copy_from_slice(&width.to_be_bytes());
    header[4..8].copy_from_slice(&height.to_be_bytes());
    header[8] = 8; // Bit depth.
    header[9] = 6; // Truecolor with alpha.
    write_chunk(&mut png, b"IHDR", &header);
    write_chunk(&mut png, b"IDAT", &zlib);
    write_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(data);

    let mut crc = u32::MAX;
    for &byte in kind.iter().chain(data) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    png.extend_from_slice(&(!crc).to_be_bytes());
}

#[repr(C)]
struct IconInfo {
    is_icon: i32,
    hot_x: u32,
    hot_y: u32,
    mask: isize,
    color: isize,
}

#[repr(C)]
struct Bitmap {
    kind: i32,
    width: i32,
    height: i32,
    width_bytes: i32,
    planes: u16,
    bits_pixel: u16,
    bits: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    image_size: u32,
    x_pixels_per_meter: i32,
    y_pixels_per_meter: i32,
    colors_used: u32,
    colors_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [u32; 2],
}

#[repr(C)]
struct ShellFileInfo {
    icon: isize,
    icon_index: i32,
    attributes: u32,
    display_name: [u16; 260],
    type_name: [u16; 80],
}

#[link(name = "user32")]
extern "system" {
    fn PrivateExtractIconsW(
        file: *const u16,
        index: i32,
        width: i32,
        height: i32,
        icons: *mut isize,
        ids: *mut u32,
        count: u32,
        flags: u32,
    ) -> u32;
    fn DestroyIcon(icon: isize) -> i32;
    fn GetIconInfo(icon: isize, info: *mut IconInfo) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateCompatibleDC(dc: isize) -> isize;
    fn DeleteDC(dc: isize) -> i32;
    fn DeleteObject(object: isize) -> i32;
    fn GetObjectW(object: isize, size: i32, info: *mut c_void) -> i32;
    fn GetDIBits(
        dc: isize,
        bitmap: isize,
        first: u32,
        lines: u32,
        pixels: *mut c_void,
        info: *mut BitmapInfo,
        usage: u32,
    ) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetFileInfoW(
        path: *const u16,
        attributes: u32,
        info: *mut ShellFileInfo,
        size: u32,
        flags: u32,
    ) -> usize;
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptBinaryToStringA(
        binary: *const u8,
        bytes: u32,
        flags: u32,
        string: *mut u8,
        chars: *mut u32,
    ) -> i32;

    #[cfg(test)]
    fn CryptStringToBinaryA(
        string: *const u8,
        chars: u32,
        flags: u32,
        binary: *mut u8,
        bytes: *mut u32,
        skip: *mut u32,
        actual_flags: *mut u32,
    ) -> i32;
}

#[cfg(test)]
pub(super) fn decode_data_url(url: &str) -> Vec<u8> {
    let encoded = url
        .strip_prefix(PNG_DATA_URL)
        .expect("expected PNG data URL");
    let mut png = vec![0; encoded.len()];
    let mut size = png.len() as u32;
    assert_ne!(
        unsafe {
            CryptStringToBinaryA(
                encoded.as_ptr(),
                encoded.len() as u32,
                CRYPT_STRING_BASE64,
                png.as_mut_ptr(),
                &mut size,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        0
    );
    png.truncate(size as usize);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mask_restores_alpha_with_dword_aligned_rows() {
        let mask = [0b1000_0000, 0, 0, 0, 0b0100_0000, 0, 0, 0];
        let mut pixels = [0; 16];
        apply_mask(&mut pixels, &mask, 2, 2);
        assert_eq!(
            [pixels[3], pixels[7], pixels[11], pixels[15]],
            [0, 255, 255, 0]
        );
    }
}
