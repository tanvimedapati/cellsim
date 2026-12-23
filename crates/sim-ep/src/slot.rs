use crate::fleet::unit;

const NAME_HASH_STEP: u64 = 31;
const GUARD_DIV: u64 = 2;

pub fn hash_of(ep_id: &str) -> u64 {
    ep_id.bytes().fold(0u64, |a, b| {
        a.wrapping_mul(NAME_HASH_STEP).wrapping_add(u64::from(b))
    })
}

pub fn phase_ms(hash: u64, interval_ms: u64) -> u64 {
    let at = (unit(hash) * interval_ms as f64) as u64;
    at.min(interval_ms.saturating_sub(1))
}

pub fn next_ms(phase: u64, interval_ms: u64, from_ms: u64) -> u64 {
    let interval = interval_ms.max(1);
    let into = from_ms % interval;
    let lap = if phase >= into { 0 } else { interval };
    from_ms - into + phase + lap
}

pub fn guard_ms(interval_ms: u64) -> u64 {
    interval_ms / GUARD_DIV
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: u64 = 600_000;
    const IDS: u64 = 10_000;
    const BUCKETS: usize = 10;
    const SKEW_PCT: usize = 15;

    #[test]
    fn lands_on_phase() {
        for from in [0, 1, 599_999, 600_000, 123_456_789] {
            let at = next_ms(250_000, INTERVAL, from);
            assert_eq!(at % INTERVAL, 250_000);
            assert!(at >= from);
            assert!(at < from + INTERVAL);
        }
    }

    #[test]
    fn same_lap() {
        assert_eq!(next_ms(50, 60, 40), 50);
        assert_eq!(next_ms(10, 60, 40), 70);
    }

    #[test]
    fn phase_in_range() {
        for n in 0..IDS {
            let id = format!("ep-{n:05}");
            assert!(phase_ms(hash_of(&id), INTERVAL) < INTERVAL);
        }
    }

    #[test]
    fn spread_even() {
        let mut seen = [0usize; BUCKETS];
        for n in 0..IDS {
            let id = format!("ep-{n:05}");
            let at = phase_ms(hash_of(&id), INTERVAL);
            seen[(at * BUCKETS as u64 / INTERVAL) as usize] += 1;
        }
        let each = IDS as usize / BUCKETS;
        let slack = each * SKEW_PCT / 100;
        for n in seen {
            assert!(n.abs_diff(each) <= slack, "{seen:?}");
        }
    }

    #[test]
    fn guard_half() {
        assert_eq!(guard_ms(INTERVAL), 300_000);
    }
}
