//tell the cell
//author : tanvi medapati
use proto::regional::ControlKind;

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("cell unreachable")]
    Down,
}

pub trait Control: Send + Sync {
    fn send(
        &self,
        kind: ControlKind,
        tenant: &str,
        ep_id: Option<&str>,
        ver: Option<u64>,
    ) -> Result<(), ControlError>;
}

pub struct NullControl;

impl Control for NullControl {
    fn send(
        &self,
        _kind: ControlKind,
        _tenant: &str,
        _ep_id: Option<&str>,
        _ver: Option<u64>,
    ) -> Result<(), ControlError> {
        Ok(())
    }
}
