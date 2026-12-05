use std::time::Duration;

const DEFAULT_INITIAL_DELAY: Duration = Duration::from_millis(250);
const DEFAULT_MAX_DELAY: Duration = Duration::from_secs(5);

/// Bounded exponential reconnect backoff shared by IPC clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectBackoff {
    initial: Duration,
    max: Duration,
    attempts: u32,
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new(DEFAULT_INITIAL_DELAY, DEFAULT_MAX_DELAY)
    }
}

impl ReconnectBackoff {
    pub fn new(initial: Duration, max: Duration) -> Self {
        let clamped_initial = if initial.is_zero() {
            DEFAULT_INITIAL_DELAY
        } else {
            initial
        };
        let clamped_max = max.max(clamped_initial);
        Self {
            initial: clamped_initial,
            max: clamped_max,
            attempts: 0,
        }
    }

    /// Returns the next bounded backoff delay and advances the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempts.min(16);
        let multiplier = 1u32 << shift;
        self.attempts = self.attempts.saturating_add(1);
        self.initial.saturating_mul(multiplier).min(self.max)
    }

    /// Resets attempt tracking after a successful connection and handshake.
    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub const fn attempts(&self) -> u32 {
        self.attempts
    }
}
