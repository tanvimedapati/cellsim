//wait calculation
use common::config::Retry;
use std::time::Duration;

const MAX_SHIFT: u32 = 20;
const PCT: f64 = 100.0;

pub fn wait(cfg: &Retry, attempt: u32, hint_s: Option<u64>, unit: f64) -> Duration {
    let grown = Duration::from_millis(cfg.base_ms.saturating_mul(1u64 << attempt.min(MAX_SHIFT)));
    let asked = hint_s.map_or(Duration::ZERO, Duration::from_secs);
    let base = grown.max(asked).min(Duration::from_secs(cfg.cap_s));
    base + base.mul_f64(f64::from(cfg.jitter_pct) / PCT * unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Retry {
        Retry::default()
    }

    #[test]
    fn first() {
        assert_eq!(wait(&cfg(), 0, None, 0.0), Duration::from_millis(500));
    }

    #[test]
    fn grows() {
        assert_eq!(wait(&cfg(), 1, None, 0.0), Duration::from_millis(1000));
        assert_eq!(wait(&cfg(), 2, None, 0.0), Duration::from_millis(2000));
    }

    #[test]
    fn capped() {
        assert_eq!(wait(&cfg(), 40, None, 0.0), Duration::from_secs(30));
    }

    #[test]
    fn honours_hint() {
        assert_eq!(wait(&cfg(), 0, Some(7), 0.0), Duration::from_secs(7));
    }

    #[test]
    fn hint_capped() {
        assert_eq!(wait(&cfg(), 0, Some(90), 0.0), Duration::from_secs(30));
    }

    #[test]
    fn jitter_in_range() {
        assert_eq!(wait(&cfg(), 0, None, 0.5), Duration::from_millis(625));
        assert_eq!(wait(&cfg(), 0, None, 1.0), Duration::from_millis(750));
    }
}
