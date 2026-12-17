use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::io::{Read, Write};

pub const GZIP: &str = "gzip";
pub const MIN_BYTES: usize = 4096;
const MAX_PLAIN_BYTES: u64 = 64 * 1024 * 1024;

pub fn pack(plain: &str) -> String {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(plain.as_bytes()).expect("write to memory");
    STANDARD.encode(e.finish().expect("write to memory"))
}

pub fn unpack(packed: &str) -> Option<String> {
    let raw = STANDARD.decode(packed).ok()?;
    let mut out = String::new();
    GzDecoder::new(&raw[..])
        .take(MAX_PLAIN_BYTES)
        .read_to_string(&mut out)
        .ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: usize = 10_000;
    const MIN_RATIO: usize = 3;

    fn ids() -> String {
        (1..=IDS)
            .map(|n| format!("\"ep-{n:04}\""))
            .collect::<Vec<_>>()
            .join(",")
    }

    #[test]
    fn round() {
        let text = ids();
        assert_eq!(unpack(&pack(&text)).as_deref(), Some(text.as_str()));
    }

    #[test]
    fn smaller() {
        let text = ids();
        assert!(pack(&text).len() * MIN_RATIO < text.len());
    }

    #[test]
    fn junk() {
        assert_eq!(unpack("not base64 !"), None);
        assert_eq!(unpack(&STANDARD.encode(b"plain text")), None);
    }

    #[test]
    fn empty() {
        assert_eq!(unpack(&pack("")).as_deref(), Some(""));
    }
}
