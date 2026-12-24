//! Sends a PADDING cell whenever a link has been idle for a random time. Internet providers
//! keep records of connections, and begin a new record after a pause of 10 seconds or more.
//! Without pauses, a record covers up to half an hour and does not show when in that time the
//! client was used. The relay does the same from its end. See
//! <https://spec.torproject.org/padding-spec/connection-level-padding.html>.
//!
//! This follows C Tor (channelpadding.c). Unlike in the specification, a cell that arrives
//! starts the wait again too, not only one that is sent.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt;
use tokio::time::Instant;

use crate::cell;
use crate::internal::alarm::Alarm;

/// The first version of the link protocol that has padding.
const MIN_VERSION: u16 = 5;

/// The parameters of the consensus for padding.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Params {
    /// The limits of the wait before a cell is sent; none is sent if both are 0.
    low: Duration,
    high: Duration,
    /// Whether to begin before a circuit has been used.
    before_usage: bool,
}

impl Params {
    /// Reads the parameters, with the defaults and limits of C Tor.
    pub(super) fn new(consensus: &HashMap<String, i64>) -> Params {
        let param = |name: &str, default: i64, least: i64, most: i64| {
            consensus.get(name).copied().unwrap_or(default).clamp(least, most)
        };
        let low = param("nf_ito_low", 1500, 0, 60000);
        let high = param("nf_ito_high", 9500, low, 60000);
        Params {
            low: Duration::from_millis(low as u64),
            high: Duration::from_millis(high as u64),
            before_usage: param("nf_pad_before_usage", 1, 0, 1) == 1,
        }
    }

    /// Returns a new random wait, or 0 if there is no padding.
    fn wait(&self) -> Duration {
        if self.high == self.low {
            return self.low;
        }
        let mut rng = rand::rng();
        let range = Duration::ZERO..self.high - self.low;
        self.low + rng.random_range(range.clone()).max(rng.random_range(range))
    }
}

impl Default for Params {
    fn default() -> Params {
        Params::new(&HashMap::new())
    }
}

/// When a link sends the next PADDING.
pub(super) struct Padding {
    version: u16,
    /// Those of [`super::Links`], if the link belongs to one.
    params: Arc<Mutex<Params>>,
    state: Mutex<State>,
    /// Goes off when the link is to send one.
    pub(super) alarm: Alarm,
}

#[derive(Default)]
struct State {
    /// Whether a circuit on the link was extended.
    extended: bool,
    /// Whether a RELAY cell arrived after that.
    used: bool,
}

impl Padding {
    pub(super) fn new(version: u16, params: Arc<Mutex<Params>>) -> Padding {
        Padding { version, params, state: Mutex::default(), alarm: Alarm::default() }
    }

    #[cfg(test)]
    pub(super) fn params_for_test(&self) -> &Mutex<Params> {
        &self.params
    }

    /// Has the link padded from now on until it is closed.
    pub(super) fn start(&self) {
        if self.version >= MIN_VERSION {
            let mut state = self.state.lock().unwrap();
            state.extended = true;
            self.restart(&state);
        }
    }

    /// Notes that cells were sent.
    pub(super) fn sent(&self) {
        self.restart(&self.state.lock().unwrap());
    }

    /// Notes that a cell has arrived.
    pub(super) fn received(&self, command: u8) {
        let mut state = self.state.lock().unwrap();
        state.used |= state.extended && command == cell::RELAY;
        self.restart(&state);
    }

    /// Starts the wait again, if the link is to be padded.
    fn restart(&self, state: &State) {
        if !state.extended {
            return;
        }
        let params = *self.params.lock().unwrap();
        let wait = if state.used || params.before_usage { params.wait() } else { Duration::ZERO };
        if wait.is_zero() {
            self.alarm.clear();
        } else {
            self.alarm.set(Instant::now() + wait);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params() {
        for (name, consensus, low, high, before_usage) in [
            ("defaults", &[][..], 1500, 9500, true),
            ("others", &[("nf_ito_low", 2000), ("nf_ito_high", 3000), ("nf_pad_before_usage", 0)], 2000, 3000, false),
            ("off", &[("nf_ito_low", 0), ("nf_ito_high", 0)], 0, 0, true),
            ("too low", &[("nf_ito_low", -1), ("nf_ito_high", -1), ("nf_pad_before_usage", -1)], 0, 0, false),
            (
                "too high",
                &[("nf_ito_low", 60001), ("nf_ito_high", 70000), ("nf_pad_before_usage", 2)],
                60000,
                60000,
                true,
            ),
            ("high below low", &[("nf_ito_low", 9600)], 9600, 9600, true),
        ] {
            let consensus = consensus.iter().map(|&(name, value)| (name.to_owned(), value)).collect();
            let [low, high] = [low, high].map(Duration::from_millis);
            assert_eq!(Params::new(&consensus), Params { low, high, before_usage }, "{name}");
        }
    }

    /// The wait is the larger of two random numbers.
    #[test]
    fn distribution_of_waits() {
        const COUNT: usize = 100_000;
        let params = Params::default();
        let mut waits: Vec<_> = (0..COUNT).map(|_| params.wait()).collect();
        waits.sort();
        assert!(waits[0] >= params.low && waits[COUNT - 1] < params.high);
        for share in [0.04, 0.25, 0.49, 0.81_f64] {
            let wait = waits[(share * COUNT as f64) as usize] - params.low;
            let got = wait.div_duration_f64(params.high - params.low);
            assert!((got - share.sqrt()).abs() < 0.02, "a share of {share} of the waits ends at {got} of the range");
        }
    }
}
