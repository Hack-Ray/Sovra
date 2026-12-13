use sovra_ports::Clock;

#[derive(Debug)]
pub struct FakeClock {
    unix_seconds: u64,
}

impl FakeClock {
    pub fn new(unix_seconds: u64) -> Self {
        Self { unix_seconds }
    }

    pub fn advance(&mut self, seconds: u64) {
        self.unix_seconds = self
            .unix_seconds
            .checked_add(seconds)
            .expect("fake clock overflow");
    }
}

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.unix_seconds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_without_waiting() {
        let mut clock = FakeClock::new(100);
        let port: &dyn Clock = &clock;
        assert_eq!(port.now_unix(), 100);
        clock.advance(86_400);
        assert_eq!(clock.now_unix(), 86_500);
    }
}
