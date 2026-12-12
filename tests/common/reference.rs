//! A small, safe, allocating decoder and encoder written from the format description. The fuzz targets and the
//! differential tests compare the library with it, so this file must not share code with `src/`.
#![allow(
    clippy::cast_possible_truncation,
    reason = "Reference fixtures use low cipher bytes and bounded archive lengths."
)]

use std::io::{Read, Seek, SeekFrom};

pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

fn u32_at(data: &[u8], pos: usize) -> Option<u32> {
    let bytes = data.get(pos..pos.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn range(data: &[u8], pos: usize, len: u32) -> Option<&[u8]> {
    data.get(pos..pos.checked_add(len as usize)?)
}

const fn step(key: u32) -> u32 {
    key.wrapping_mul(7).wrapping_add(3)
}

/// The content cipher: the key steps every 4 bytes.
fn content(mut key: u32, bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if index != 0 && index % 4 == 0 {
                key = step(key);
            }
            byte ^ key.to_le_bytes()[index % 4]
        })
        .collect()
}

fn reference_older(data: &[u8]) -> Option<Entries> {
    let (mut key, mut pos, mut entries) = (0xDEAD_CAFEu32, 8, Vec::new());

    while pos != data.len() {
        let path_len = u32_at(data, pos)? ^ key;
        key = step(key);
        pos += 4;

        let mut path = Vec::new();
        for byte in range(data, pos, path_len)? {
            path.push(byte ^ key as u8);
            key = step(key);
        }
        pos += path_len as usize;

        let data_len = u32_at(data, pos)? ^ key;
        key = step(key);
        pos += 4;

        entries.push((path, content(key, range(data, pos, data_len)?)));
        pos += data_len as usize;
    }

    Some(entries)
}

fn reference_vxace(data: &[u8]) -> Option<Entries> {
    let key = u32_at(data, 8)?.wrapping_mul(9).wrapping_add(3);
    let (mut pos, mut table) = (12, Vec::new());

    loop {
        let offset = u32_at(data, pos)? ^ key;
        if offset == 0 {
            break;
        }

        let size = u32_at(data, pos + 4)? ^ key;
        let entry_key = u32_at(data, pos + 8)? ^ key;
        let path_len = u32_at(data, pos + 12)? ^ key;

        let path = range(data, pos + 16, path_len)?
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ key.to_le_bytes()[index % 4])
            .collect();
        table.push((offset as usize, size, entry_key, path));
        pos += 16 + path_len as usize;
    }

    // Contents follow the table, in entry order and without overlap.
    let mut min_offset = pos.checked_add(4).filter(|&end| end <= data.len())?;
    let mut entries = Vec::new();
    for (offset, size, entry_key, path) in table {
        if offset < min_offset {
            return None;
        }

        let bytes = range(data, offset, size)?;
        min_offset = offset + size as usize;
        entries.push((path, content(entry_key, bytes)));
    }

    Some(entries)
}

/// Decodes `data` if it is a valid archive of either engine, and returns `None` otherwise.
pub fn reference(data: &[u8]) -> Option<Entries> {
    if data.get(..7)? != b"RGSSAD\0" {
        return None;
    }

    match data.get(7)? {
        1 => reference_older(data),
        3 => reference_vxace(data),
        _ => None,
    }
}

/// Writes `entries` as `engine` (1 or 3) from the format description, so that `encrypt` can't agree with itself.
pub fn reference_encode(entries: &Entries, engine: u8) -> Vec<u8> {
    let mut out = b"RGSSAD\0".to_vec();
    out.push(engine);

    if engine == 1 {
        let mut key = 0xDEAD_CAFE;
        for (path, data) in entries {
            out.extend_from_slice(&((path.len() as u32) ^ key).to_le_bytes());
            key = step(key);
            for &byte in path {
                out.push(byte ^ key as u8);
                key = step(key);
            }
            out.extend_from_slice(&((data.len() as u32) ^ key).to_le_bytes());
            key = step(key);
            out.extend(content(key, data));
        }
    } else {
        // A zero seed gives key 3. Entry keys are stored as zero, and every entry's content starts from key 3.
        let key: u32 = 3;
        out.extend_from_slice(&0u32.to_le_bytes());

        let table: usize = entries.iter().map(|(path, _)| 16 + path.len()).sum();
        // Content starts after the seed, the table, the terminator and 12 zero bytes.
        let mut offset = 12 + table + 16;
        for (path, data) in entries {
            out.extend_from_slice(&((offset as u32) ^ key).to_le_bytes());
            out.extend_from_slice(&((data.len() as u32) ^ key).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&((path.len() as u32) ^ key).to_le_bytes());
            out.extend(
                path.iter()
                    .enumerate()
                    .map(|(index, byte)| byte ^ key.to_le_bytes()[index % 4]),
            );
            offset += data.len();
        }

        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(&[0; 12]);
        for (_, data) in entries {
            out.extend(content(key, data));
        }
    }

    out
}

/// Returns at most `1 + (seed + reads) % 7` bytes per read, so reads stop in the middle of words at points the input
/// chooses.
pub struct Trickle<R> {
    pub inner: R,
    pub seed: usize,
    pub reads: usize,
}

impl<R: Read> Read for Trickle<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        let limit = 1 + (self.seed + self.reads) % 7;
        let end = buf.len().min(limit);
        self.inner.read(&mut buf[..end])
    }
}

impl<R: Seek> Seek for Trickle<R> {
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(from)
    }
}
