use serde::Serialize;

const FIRST: &str = "Platform Admin";
const CENTRAL: &str = "Central CP";
const REGIONAL: &str = "Regional CP";
const EKI: &str = "EKI Crypto Core";
const CELL: &str = "Cell (EPM)";
const ENDPOINT: &str = "Endpoint";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Registered,
    Enrolled,
    Certified,
    Present,
    KeySet,
    Challenged,
    Reported,
}

const STEPS: [(Stage, &str, &str, &str); 16] = [
    (
        Stage::Registered,
        FIRST,
        CENTRAL,
        "Pre-register endpoint, assign cell",
    ),
    (
        Stage::Registered,
        CENTRAL,
        FIRST,
        "Enrolment credential returned",
    ),
    (
        Stage::Enrolled,
        ENDPOINT,
        CELL,
        "Enrol with credential and CSR",
    ),
    (
        Stage::Certified,
        CELL,
        REGIONAL,
        "Validate enrolment, issue certificate",
    ),
    (
        Stage::Present,
        CELL,
        ENDPOINT,
        "Certificate, mTLS and config returned",
    ),
    (
        Stage::KeySet,
        REGIONAL,
        REGIONAL,
        "Check tenant, endpoint and cell, request key set",
    ),
    (Stage::KeySet, REGIONAL, EKI, "Kauth generation request"),
    (
        Stage::KeySet,
        EKI,
        EKI,
        "Entropy ready, generate 256-bit Kauth set",
    ),
    (Stage::KeySet, EKI, REGIONAL, "Signed key packages returned"),
    (
        Stage::KeySet,
        REGIONAL,
        CELL,
        "Cell package delivered and installed",
    ),
    (
        Stage::KeySet,
        ENDPOINT,
        CELL,
        "Endpoint fetches its package",
    ),
    (Stage::KeySet, CELL, ENDPOINT, "Key set activated"),
    (Stage::Challenged, CELL, ENDPOINT, "Fresh challenge"),
    (Stage::Challenged, ENDPOINT, CELL, "HMAC-SHA256 response"),
    (
        Stage::Challenged,
        CELL,
        CELL,
        "Verify and consume Kauth, single use",
    ),
    (
        Stage::Reported,
        CELL,
        REGIONAL,
        "Authentication status and events",
    ),
];

#[derive(Debug, Clone, Copy, Default)]
pub struct Seen {
    pub registered: bool,
    pub enrolled: bool,
    pub certified: bool,
    pub present: bool,
    pub key_set: bool,
    pub challenged: bool,
    pub reported: bool,
}

impl Seen {
    fn has(&self, s: Stage) -> bool {
        match s {
            Stage::Registered => self.registered,
            Stage::Enrolled => self.enrolled,
            Stage::Certified => self.certified,
            Stage::Present => self.present,
            Stage::KeySet => self.key_set,
            Stage::Challenged => self.challenged,
            Stage::Reported => self.reported,
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Step {
    pub n: usize,
    pub from: &'static str,
    pub to: &'static str,
    pub text: &'static str,
    pub done: bool,
}

pub fn steps(seen: &Seen) -> Vec<Step> {
    STEPS
        .iter()
        .enumerate()
        .map(|(i, (stage, from, to, text))| Step {
            n: i + 1,
            from,
            to,
            text,
            done: seen.has(*stage),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(seen: &Seen) -> usize {
        steps(seen).iter().filter(|s| s.done).count()
    }

    #[test]
    fn sixteen() {
        assert_eq!(steps(&Seen::default()).len(), 16);
    }

    #[test]
    fn fresh() {
        let seen = Seen {
            registered: true,
            ..Seen::default()
        };
        assert_eq!(done(&seen), 2);
    }

    #[test]
    fn enrolled() {
        let seen = Seen {
            registered: true,
            enrolled: true,
            certified: true,
            present: true,
            ..Seen::default()
        };
        assert_eq!(done(&seen), 5);
    }

    #[test]
    fn complete() {
        let seen = Seen {
            registered: true,
            enrolled: true,
            certified: true,
            present: true,
            key_set: true,
            challenged: true,
            reported: true,
        };
        assert_eq!(done(&seen), 16);
        assert!(steps(&seen).iter().all(|s| s.done));
    }

    #[test]
    fn numbered() {
        let n: Vec<usize> = steps(&Seen::default()).iter().map(|s| s.n).collect();
        assert_eq!(n, (1..=16).collect::<Vec<_>>());
    }
}
