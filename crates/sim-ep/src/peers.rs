use crate::fleet::unit;

const TARGET_KEY: u64 = 0x5eed_0001;
const CROSS_KEY: u64 = 0x5eed_0003;
const MAIN_EVERY: usize = 2;

pub fn in_main(n: usize) -> bool {
    n.is_multiple_of(MAIN_EVERY)
}

pub fn target(n: usize, count: usize) -> usize {
    let pick = (unit(n as u64 ^ TARGET_KEY) * count as f64) as usize % count;
    if pick == n {
        (pick + 1) % count
    } else {
        pick
    }
}

pub fn expect_allow(from: usize, to: usize) -> bool {
    in_main(from) && in_main(to)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Far {
    Local(usize),
    Remote(usize),
}

impl Far {
    pub fn index(self) -> usize {
        match self {
            Far::Local(i) | Far::Remote(i) => i,
        }
    }
}

pub fn choose(n: usize, count: usize, remote: usize, share: f64) -> Far {
    if remote > 0 && unit(n as u64 ^ CROSS_KEY) < share {
        let k = (unit(n as u64 ^ TARGET_KEY) * remote as f64) as usize % remote;
        Far::Remote(k)
    } else {
        Far::Local(target(n, count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNT: usize = 1000;

    #[test]
    fn never_self() {
        assert!((0..COUNT).all(|n| target(n, COUNT) != n));
    }

    #[test]
    fn in_range() {
        assert!((0..COUNT).all(|n| target(n, COUNT) < COUNT));
    }

    #[test]
    fn both_kinds() {
        let allowed = (0..COUNT)
            .filter(|n| expect_allow(*n, target(*n, COUNT)))
            .count();
        assert!(allowed > 0 && allowed < COUNT);
    }

    #[test]
    fn some_remote() {
        let far: Vec<Far> = (0..COUNT).map(|n| choose(n, COUNT, 100, 0.1)).collect();
        let cross = far.iter().filter(|f| matches!(f, Far::Remote(_))).count();
        assert!((50..150).contains(&cross), "{cross}");
        assert!(far.iter().all(|f| match f {
            Far::Remote(k) => *k < 100,
            Far::Local(t) => *t < COUNT,
        }));
    }

    #[test]
    fn no_remote_cell() {
        assert!((0..COUNT).all(|n| matches!(choose(n, COUNT, 0, 0.5), Far::Local(_))));
    }

    #[test]
    fn rule() {
        assert!(expect_allow(0, 2));
        assert!(!expect_allow(0, 1));
        assert!(!expect_allow(1, 0));
        assert!(!expect_allow(1, 3));
    }
}
