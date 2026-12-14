const FIRST: u8 = 10;
const SECOND: u8 = 64;
const ID_PREFIX: &str = "ep-";
const BYTE_BITS: u32 = 8;
const BYTE_MASK: u32 = 0xff;

pub fn for_ep(ep_id: &str) -> Option<String> {
    let n: u32 = ep_id.strip_prefix(ID_PREFIX)?.parse().ok()?;
    (n <= 0xffff).then(|| {
        format!(
            "{FIRST}.{SECOND}.{}.{}",
            (n >> BYTE_BITS) & BYTE_MASK,
            n & BYTE_MASK
        )
    })
}

pub fn ep_of(addr: &str) -> Option<String> {
    let o: Vec<u32> = addr
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let [a, b, c, d] = o[..] else { return None };
    (a == FIRST as u32 && b == SECOND as u32 && c <= BYTE_MASK && d <= BYTE_MASK)
        .then(|| format!("{ID_PREFIX}{:04}", (c << BYTE_BITS) | d))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round() {
        for n in [0u32, 1, 255, 256, 40_000, 0xffff] {
            let id = format!("ep-{n:04}");
            assert_eq!(ep_of(&for_ep(&id).unwrap()).unwrap(), id);
        }
    }

    #[test]
    fn bad() {
        assert_eq!(for_ep("x-1"), None);
        assert_eq!(for_ep("ep-70000"), None);
        assert_eq!(ep_of("junk"), None);
        assert_eq!(ep_of("10.65.0.1"), None);
        assert_eq!(ep_of("10.64.0.1.2"), None);
    }
}
