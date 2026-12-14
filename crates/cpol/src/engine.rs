//decision engine - author : tanvi medapati
use proto::admin::EndpointStatus;
use proto::error::ErrorCode;
use proto::policy::{Action, DecideReq, Decision, PolicyBundle};

const MAX_NEW_SETS_IN_TTL: u32 = 1;

pub struct Ctx<'a> {
    pub now_s: u64,
    pub enrolled: bool,
    pub status: EndpointStatus,
    pub failures: u32,
    pub sets_in_ttl: u32,
    pub old_set_used_up: bool,
    pub csr_matches: bool,
    pub offline_s: u64,
    pub peer_bundle: Option<&'a PolicyBundle>,
}

pub fn group_of<'a>(b: &'a PolicyBundle, ep: &str) -> Option<&'a str> {
    b.groups
        .iter()
        .find(|(_, members)| members.iter().any(|m| m == ep))
        .map(|(name, _)| name.as_str())
}

pub fn decide(b: &PolicyBundle, req: &DecideReq, ctx: &Ctx) -> Decision {
    let ver = b.ver;
    if !ctx.enrolled {
        return Decision::deny(ErrorCode::UnknownEndpoint, ver);
    }
    if ctx.status == EndpointStatus::Suspended {
        return Decision::deny(ErrorCode::Suspended, ver);
    }
    if ctx.offline_s > b.offline_max_s {
        return Decision::deny(ErrorCode::PolicyStale, ver);
    }
    match req.action {
        Action::Hello | Action::Auth if ctx.failures >= b.auth.max_failures => {
            Decision::deny(ErrorCode::LockedOut, ver)
        }
        Action::Keyset if ctx.sets_in_ttl >= MAX_NEW_SETS_IN_TTL && !ctx.old_set_used_up => {
            Decision::deny(ErrorCode::TooManyKeysets, ver)
        }
        Action::Cert if !ctx.csr_matches => Decision::deny(ErrorCode::CsrMismatch, ver),
        Action::Peer => decide_peer(b, req, ctx),
        _ => Decision::allow(ver),
    }
}

fn decide_peer(b: &PolicyBundle, req: &DecideReq, ctx: &Ctx) -> Decision {
    let ver = b.ver;
    let Some(peer_ep) = req.peer_ep.as_deref() else {
        return Decision::deny(ErrorCode::PeerDenied, ver);
    };
    let Some(mine) = group_of(b, &req.ep_id) else {
        return Decision::deny(ErrorCode::PeerDenied, ver);
    };
    match ctx.peer_bundle {
        Some(pb) if pb.tenant != b.tenant => cross(b, pb, mine, peer_ep, ctx.now_s),
        _ => same(b, mine, peer_ep),
    }
}

fn same(b: &PolicyBundle, mine: &str, peer_ep: &str) -> Decision {
    let ver = b.ver;
    let Some(theirs) = group_of(b, peer_ep) else {
        return Decision::deny(ErrorCode::PeerDenied, ver);
    };
    match b.peers.iter().find(|r| r.from == mine && r.to == theirs) {
        Some(r) if r.allow => match r.idle_s {
            Some(i) => Decision::allow(ver).with_idle(i),
            None => Decision::allow(ver),
        },
        _ => Decision::deny(ErrorCode::PeerDenied, ver),
    }
}

fn cross(b: &PolicyBundle, pb: &PolicyBundle, mine: &str, peer_ep: &str, now_s: u64) -> Decision {
    let ver = b.ver;
    let Some(theirs) = group_of(pb, peer_ep) else {
        return Decision::deny(ErrorCode::NoGrant, ver);
    };
    let held = |holder: &PolicyBundle, other: &str, from: &str, to: &str| {
        holder
            .cross_tenant
            .iter()
            .any(|g| g.to_tenant == other && g.from == from && g.to == to && g.expires > now_s)
    };
    if held(b, &pb.tenant, mine, theirs) && held(pb, &b.tenant, theirs, mine) {
        Decision::allow(ver)
    } else {
        Decision::deny(ErrorCode::NoGrant, ver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::policy::{AuthRules, CertRules, Grant, KeyRules, PeerRule};
    use std::collections::BTreeMap;

    const NOW: u64 = 100;
    const LATER: u64 = 200;
    const OFFLINE_MAX: u64 = 3600;
    const IDLE: u64 = 1800;

    fn bundle(tenant: &str, group: &str, ep: &str) -> PolicyBundle {
        PolicyBundle {
            ver: 7,
            tenant: tenant.into(),
            issued_at: 1,
            auth: AuthRules {
                interval_s: 10,
                max_failures: 5,
                lockout_s: 300,
            },
            keys: KeyRules {
                set_size: 5,
                threshold: 2,
                ttl_s: 30,
            },
            keepalive_s: 60,
            cert: CertRules {
                life_s: 3600,
                renew_fraction: 0.8,
            },
            groups: BTreeMap::from([(group.to_string(), vec![ep.to_string()])]),
            peers: vec![],
            cross_tenant: vec![],
            offline_max_s: OFFLINE_MAX,
        }
    }

    fn grant(to_tenant: &str, from: &str, to: &str, expires: u64) -> Grant {
        Grant {
            to_tenant: to_tenant.into(),
            from: from.into(),
            to: to.into(),
            expires,
        }
    }

    fn req(action: Action, peer: Option<&str>) -> DecideReq {
        DecideReq {
            tenant: "T1".into(),
            ep_id: "ep-a".into(),
            action,
            peer_ep: peer.map(str::to_string),
            peer_tenant: None,
        }
    }

    fn ctx<'a>(peer_bundle: Option<&'a PolicyBundle>) -> Ctx<'a> {
        Ctx {
            now_s: NOW,
            enrolled: true,
            status: EndpointStatus::Active,
            failures: 0,
            sets_in_ttl: 0,
            old_set_used_up: false,
            csr_matches: true,
            offline_s: 0,
            peer_bundle,
        }
    }

    fn two_tenants() -> (PolicyBundle, PolicyBundle) {
        let mut a = bundle("T1", "finance", "ep-a");
        let mut b = bundle("T2", "payments", "ep-b");
        a.cross_tenant
            .push(grant("T2", "finance", "payments", LATER));
        b.cross_tenant
            .push(grant("T1", "payments", "finance", LATER));
        (a, b)
    }

    #[test]
    fn hello_is_allowed() {
        let b = bundle("T1", "finance", "ep-a");
        assert!(decide(&b, &req(Action::Hello, None), &ctx(None)).allow);
    }

    #[test]
    fn a_suspended_endpoint_is_denied_everything() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.status = EndpointStatus::Suspended;
        let d = decide(&b, &req(Action::Auth, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::Suspended));
    }

    #[test]
    fn too_long_offline_is_stale() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.offline_s = OFFLINE_MAX + 1;
        let d = decide(&b, &req(Action::Auth, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::PolicyStale));
    }

    #[test]
    fn exactly_the_offline_limit_is_still_fine() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.offline_s = OFFLINE_MAX;
        assert!(decide(&b, &req(Action::Auth, None), &c).allow);
    }

    #[test]
    fn a_peer_rule_allows_and_carries_idle() {
        let mut b = bundle("T1", "finance", "ep-a");
        b.groups.insert("it".into(), vec!["ep-c".into()]);
        b.peers.push(PeerRule {
            from: "finance".into(),
            to: "it".into(),
            allow: true,
            idle_s: Some(IDLE),
        });
        let d = decide(&b, &req(Action::Peer, Some("ep-c")), &ctx(None));
        assert!(d.allow);
        assert_eq!(d.obligations.idle_s, Some(IDLE));
    }

    #[test]
    fn no_peer_rule_means_deny() {
        let mut b = bundle("T1", "finance", "ep-a");
        b.groups.insert("it".into(), vec!["ep-c".into()]);
        let d = decide(&b, &req(Action::Peer, Some("ep-c")), &ctx(None));
        assert_eq!(d.reason, Some(ErrorCode::PeerDenied));
    }

    #[test]
    fn an_explicit_deny_rule_denies() {
        let mut b = bundle("T1", "finance", "ep-a");
        b.groups.insert("it".into(), vec!["ep-c".into()]);
        b.peers.push(PeerRule {
            from: "finance".into(),
            to: "it".into(),
            allow: false,
            idle_s: None,
        });
        let d = decide(&b, &req(Action::Peer, Some("ep-c")), &ctx(None));
        assert_eq!(d.reason, Some(ErrorCode::PeerDenied));
    }

    #[test]
    fn a_peer_request_without_a_peer_is_denied() {
        let b = bundle("T1", "finance", "ep-a");
        let d = decide(&b, &req(Action::Peer, None), &ctx(None));
        assert_eq!(d.reason, Some(ErrorCode::PeerDenied));
    }

    #[test]
    fn two_matching_grants_allow_cross_tenant() {
        let (a, b) = two_tenants();
        assert!(decide(&a, &req(Action::Peer, Some("ep-b")), &ctx(Some(&b))).allow);
    }

    #[test]
    fn one_sided_grant_is_no_grant() {
        let (a, mut b) = two_tenants();
        b.cross_tenant.clear();
        let d = decide(&a, &req(Action::Peer, Some("ep-b")), &ctx(Some(&b)));
        assert_eq!(d.reason, Some(ErrorCode::NoGrant));
    }

    #[test]
    fn an_expired_grant_is_no_grant() {
        let (mut a, b) = two_tenants();
        a.cross_tenant[0].expires = NOW;
        let d = decide(&a, &req(Action::Peer, Some("ep-b")), &ctx(Some(&b)));
        assert_eq!(d.reason, Some(ErrorCode::NoGrant));
    }

    #[test]
    fn a_grant_for_other_groups_is_no_grant() {
        let (mut a, b) = two_tenants();
        a.cross_tenant[0].to = "other".into();
        let d = decide(&a, &req(Action::Peer, Some("ep-b")), &ctx(Some(&b)));
        assert_eq!(d.reason, Some(ErrorCode::NoGrant));
    }

    #[test]
    fn an_unknown_endpoint_is_refused() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.enrolled = false;
        let d = decide(&b, &req(Action::Hello, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::UnknownEndpoint));
    }

    #[test]
    fn failures_at_the_limit_lock_out() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.failures = b.auth.max_failures;
        let d = decide(&b, &req(Action::Auth, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::LockedOut));
    }

    #[test]
    fn failures_under_the_limit_pass() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.failures = b.auth.max_failures - 1;
        assert!(decide(&b, &req(Action::Auth, None), &c).allow);
    }

    #[test]
    fn a_second_new_set_is_refused() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.sets_in_ttl = MAX_NEW_SETS_IN_TTL;
        let d = decide(&b, &req(Action::Keyset, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::TooManyKeysets));
    }

    #[test]
    fn a_new_set_is_fine_once_the_old_one_is_used_up() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.sets_in_ttl = MAX_NEW_SETS_IN_TTL;
        c.old_set_used_up = true;
        assert!(decide(&b, &req(Action::Keyset, None), &c).allow);
    }

    #[test]
    fn a_csr_for_another_endpoint_is_refused() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.csr_matches = false;
        let d = decide(&b, &req(Action::Cert, None), &c);
        assert_eq!(d.reason, Some(ErrorCode::CsrMismatch));
    }

    #[test]
    fn a_csr_mismatch_only_matters_for_cert() {
        let b = bundle("T1", "finance", "ep-a");
        let mut c = ctx(None);
        c.csr_matches = false;
        assert!(decide(&b, &req(Action::Hello, None), &c).allow);
    }
}
