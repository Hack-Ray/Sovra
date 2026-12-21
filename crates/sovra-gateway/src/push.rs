//! Gateway wake policy. Only the adapter knows the endpoint or sees the
//! encrypted reminder. A failed wake remains eligible for retry.
use sovra_ports::{
    server::{PortError, PushProvider},
    Clock,
};
use sovra_protocol::DeviceId;

pub enum Dispatch {
    Idle,
    Coalesced,
    Sent,
}

pub struct Wake {
    pub device: DeviceId,
    pub online: bool,
    pub pending: bool,
    pub reminder_due: bool,
    pub last_wake: Option<u64>,
}

impl Wake {
    pub fn dispatch(
        &self,
        clock: &dyn Clock,
        provider: &dyn PushProvider,
    ) -> Result<Dispatch, PortError> {
        if !(self.reminder_due || self.pending && !self.online) {
            return Ok(Dispatch::Idle);
        }
        if self
            .last_wake
            .is_some_and(|last| clock.now_unix().saturating_sub(last) < 10)
        {
            return Ok(Dispatch::Coalesced);
        }
        provider.wake(self.device)?;
        Ok(Dispatch::Sent)
    }
}
