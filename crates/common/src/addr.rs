const FIRST: u8 = 10;
const SECOND: u8 = 64;
const ID_PREFIX: &str = "ep-";
const BYTE_BITS: u32 = 8;
const BYTE_MASK: u32 = 0xff;
const REMOTE_SECOND: u8 = 65;
const REMOTE_PREFIX: &str = "rep-";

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

fn tail(addr: &str, second: u8) -> Option<u32> {
    let o: Vec<u32> = addr
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let [a, b, c, d] = o[..] else { return None };
    (a == FIRST as u32 && b == second as u32 && c <= BYTE_MASK && d <= BYTE_MASK)
        .then_some((c << BYTE_BITS) | d)
}

pub fn for_remote(k: u32) -> Option<String> {
    (k <= 0xffff).then(|| {
        format!(
            "{FIRST}.{REMOTE_SECOND}.{}.{}",
            (k >> BYTE_BITS) & BYTE_MASK,
            k & BYTE_MASK
        )
    })
}

pub fn remote_index(addr: &str) -> Option<u32> {
    tail(addr, REMOTE_SECOND)
}

pub fn remote_id(k: u32) -> String {
    format!("{REMOTE_PREFIX}{k:04}")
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

    #[test]
    fn far_round() {
        for k in [0u32, 1, 99, 256, 0xffff] {
            assert_eq!(remote_index(&for_remote(k).unwrap()), Some(k));
        }
        assert_eq!(remote_id(7), "rep-0007");
    }

    #[test]
    fn far_apart() {
        assert_eq!(remote_index(&for_ep("ep-0005").unwrap()), None);
        assert_eq!(ep_of(&for_remote(5).unwrap()), None);
        assert_eq!(remote_index("junk"), None);
    }
}
