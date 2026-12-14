use proto::regional::PeerInfo;

pub struct Peers {
    tenant: String,
    cell: String,
    count: u32,
}

impl Peers {
    pub fn new(tenant: String, cell: String, count: u32) -> Self {
        Self {
            tenant,
            cell,
            count,
        }
    }

    pub fn lookup(&self, addr: &str) -> Option<PeerInfo> {
        let k = common::addr::remote_index(addr)?;
        (k < self.count).then(|| PeerInfo {
            ep_id: common::addr::remote_id(k),
            tenant: self.tenant.clone(),
            cell: self.cell.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNT: u32 = 10;

    fn peers() -> Peers {
        Peers::new("T1".into(), "cell-2".into(), COUNT)
    }

    #[test]
    fn known() {
        let got = peers()
            .lookup(&common::addr::for_remote(3).unwrap())
            .unwrap();
        assert_eq!(got.ep_id, "rep-0003");
        assert_eq!((got.tenant.as_str(), got.cell.as_str()), ("T1", "cell-2"));
    }

    #[test]
    fn past_end() {
        let addr = common::addr::for_remote(COUNT).unwrap();
        assert!(peers().lookup(&addr).is_none());
    }

    #[test]
    fn local_address() {
        let addr = common::addr::for_ep("ep-0001").unwrap();
        assert!(peers().lookup(&addr).is_none());
    }
}
