//! Original x86-64 PE for static analysis only. Every exported caller names the
//! same helper. Stream the initialized data so the harness never owns another
//! copy of a large input. No fixture is executed.
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

pub const ENTRY: u64 = 0x1_4000_1000;
pub const STRIDE: u64 = 32;

fn put16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn write(path: &Path, mib: u32, count: u32) {
    write_with_padding(path, mib, count, 0);
}

pub fn write_with_padding(path: &Path, mib: u32, count: u32, padding: u32) {
    assert!((1..=256).contains(&mib) && (2..=4096).contains(&count));
    let code = count * STRIDE as u32;
    let text_size = (code + padding).next_multiple_of(4096);
    let data_size = mib * 1024 * 1024 - 512 - text_size;
    let rva = 0x1000 + text_size;
    let exports_size = (256 + count * 32).next_multiple_of(512);
    assert!(exports_size < data_size);
    let mut header = [0u8; 512];
    header[..2].copy_from_slice(b"MZ");
    put32(&mut header, 0x3c, 0x80);
    header[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut header, 0x84, 0x8664);
    put16(&mut header, 0x86, 2);
    put16(&mut header, 0x94, 240);
    put16(&mut header, 0x96, 0x22);
    let optional = 0x98;
    put16(&mut header, optional, 0x20b);
    put32(&mut header, optional + 4, text_size);
    put32(&mut header, optional + 8, data_size);
    put32(&mut header, optional + 16, 0x1000);
    put32(&mut header, optional + 20, 0x1000);
    put64(&mut header, optional + 24, ENTRY - 0x1000);
    put32(&mut header, optional + 32, 4096);
    put32(&mut header, optional + 36, 512);
    put16(&mut header, optional + 40, 6);
    put16(&mut header, optional + 48, 6);
    put32(
        &mut header,
        optional + 56,
        rva + data_size.next_multiple_of(4096),
    );
    put32(&mut header, optional + 60, 512);
    put16(&mut header, optional + 68, 3);
    put32(&mut header, optional + 108, 16);
    put32(&mut header, optional + 112, rva);
    put32(&mut header, optional + 116, exports_size);
    for (at, name, location, offset, size, flags) in [
        (0x188, ".text", 0x1000, 512, text_size, 0x6000_0020),
        (
            0x1b0,
            ".rdata",
            rva,
            512 + text_size,
            data_size,
            0x4000_0040,
        ),
    ] {
        header[at..at + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut header, at + 8, size);
        put32(&mut header, at + 12, location);
        put32(&mut header, at + 16, size);
        put32(&mut header, at + 20, offset);
        put32(&mut header, at + 36, flags);
    }
    let mut text = vec![0xcc; text_size as usize];
    text[code as usize..(code + padding) as usize].fill(0x90);
    let mut exports = vec![0; exports_size as usize];
    put32(&mut exports, 12, rva + 48);
    exports[48..58].copy_from_slice(b"fixture.pe");
    put32(&mut exports, 16, 1);
    put32(&mut exports, 20, count);
    put32(&mut exports, 24, count);
    put32(&mut exports, 28, rva + 64);
    put32(&mut exports, 32, rva + 64 + count * 4);
    put32(&mut exports, 36, rva + 64 + count * 8);
    for i in 0..count as usize {
        let offset = i * STRIDE as usize;
        if i == 0 {
            // mov eax, ecx / add eax, 7 / ret
            text[..6].copy_from_slice(&[0x8b, 0xc1, 0x83, 0xc0, 7, 0xc3]);
        } else {
            // sub rsp,40 / mov ecx,i / call helper / add rsp,40 / ret
            let body = &mut text[offset..offset + 19];
            body[..5].copy_from_slice(&[0x48, 0x83, 0xec, 0x28, 0xb9]);
            put32(body, 5, i as u32);
            body[9] = 0xe8;
            put32(body, 10, (-(offset as i32) - 14) as u32);
            body[14..].copy_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
        }
        let name_at = 64 + count as usize * 10 + i * 16;
        let name = format!("example_{i:04}");
        exports[name_at..name_at + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut exports, 64 + i * 4, 0x1000 + offset as u32);
        put32(
            &mut exports,
            64 + count as usize * 4 + i * 4,
            rva + name_at as u32,
        );
        put16(&mut exports, 64 + count as usize * 8 + i * 2, i as u16);
    }
    let mut out = BufWriter::new(File::create_new(path).unwrap());
    for bytes in [header.as_slice(), &text, &exports] {
        out.write_all(bytes).unwrap();
    }
    // Dense nonzero pages exercise the image budget even with sparse staging.
    let mut left = (data_size - exports_size) as usize;
    let block: Vec<_> = (0..65536).map(|i| (1 + i % 251) as u8).collect();
    while left != 0 {
        let length = left.min(block.len());
        out.write_all(&block[..length]).unwrap();
        left -= length;
    }
    out.flush().unwrap();
}
