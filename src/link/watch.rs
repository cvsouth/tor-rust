//! Notices when a link has died. A connection can die without either end being told, for
//! example while the computer is suspended or when a router forgets it. TCP takes many minutes
//! to notice. So a link is watched while an answer is due on it. If nothing at all arrives, not
//! even for another circuit, it goes through these steps, each of which adds to the time of the
//! one before. Any cell that arrives takes it back to the start.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use super::Channel;
use crate::cell::{self, Cell};
use crate::internal::alarm::Alarm;

/// When the relay is tested although no answer is due. If it does not answer, the link is
/// given up as soon as somebody needs it, without another wait. Until then it is left alone, as
/// it may recover. Relays send a client PADDING after at most 9.5 seconds without other cells,
/// unless the consensus says otherwise (`nf_ito_high`). The padding of this end starts their
/// wait again, so which end sends the next cell is a matter of chance. On a link that works, a
/// relay sends nothing for 90 seconds about once in 3 days, for 30 seconds 13 times an hour.
pub(super) const QUIET_AFTER: Duration = Duration::from_secs(90);
/// When the relay is asked for a sign of life. The answer that is due may have to come from
/// further away, such as a website that is down.
pub(super) const TEST_AFTER: Duration = Duration::from_secs(5);
/// When the link gets no new circuits or streams. Those that wait for an answer on it give up,
/// so that they can be tried on a new link. Open streams go on: a mobile connection can stall
/// for longer and then recover.
pub(super) const SILENT_AFTER: Duration = Duration::from_secs(5);
/// When the link is closed, with all that is still on it.
pub(super) const DEAD_AFTER: Duration = Duration::from_secs(50);

/// Called just before [`Watch::silent`] is cancelled for the first time.
pub(super) type OnSilent = Box<dyn Fn() + Send + Sync>;

/// The state of a link that is watched.
pub(super) struct Watch {
    /// Cancelled when the link does not answer.
    pub(super) silent: CancellationToken,
    on_silent: OnSilent,
    state: Mutex<State>,
    /// Goes off when the next step is due.
    pub(super) alarm: Alarm,
}

struct State {
    next: Option<(Instant, Step)>,
    /// Whether an answer is due.
    due: bool,
    /// Whether the relay still has to answer a test.
    testing: bool,
    /// Whether the relay has not answered one when no answer was due.
    quiet: bool,
    /// When the last cell arrived; `None` if that was the answer to a test.
    last: Option<Instant>,
}

#[derive(Clone, Copy)]
enum Step {
    Test,
    Silent,
    Dead,
}

impl Watch {
    pub(super) fn new(on_silent: OnSilent) -> Watch {
        let state = State { next: None, due: false, testing: false, quiet: false, last: Some(Instant::now()) };
        Watch { silent: CancellationToken::new(), on_silent, state: Mutex::new(state), alarm: Alarm::default() }
    }

    /// Has `step` taken if nothing arrives on the link for some time.
    fn unless_heard(&self, state: &mut State, wait: Duration, step: Step) {
        let at = Instant::now() + wait;
        state.next = Some((at, step));
        self.alarm.set(at);
    }
}

impl Channel {
    /// Tests the relay if nothing has arrived for [`QUIET_AFTER`]. Returns when to call this
    /// again.
    pub(super) fn check_quiet(self: &Arc<Self>, watch: &Watch) -> Duration {
        let mut state = watch.state.lock().unwrap();
        // If the relay sent nothing after its answer to a test, it does not send padding. Then
        // there is no point in testing it over and over.
        if let (None, Some(last)) = (state.next, state.last) {
            let left = QUIET_AFTER.saturating_sub(last.elapsed());
            if !left.is_zero() {
                return left;
            }
            self.start_test(watch, &mut state);
        }
        QUIET_AFTER
    }

    /// Notes that a cell is about to be sent that has to be answered.
    pub(crate) fn expect_answer(self: &Arc<Self>) {
        let Some(watch) = &self.watch else { return };
        let mut state = watch.state.lock().unwrap();
        if state.due {
            return; // Already waiting for one
        }
        state.due = true;
        if state.quiet {
            self.go_silent(watch, &mut state);
        } else if state.next.is_none() {
            // Otherwise the relay is being tested already
            watch.unless_heard(&mut state, TEST_AFTER, Step::Test);
        }
    }

    /// Takes the next step, if it is due.
    pub(super) fn take_step(self: &Arc<Self>, watch: &Watch) {
        let mut state = watch.state.lock().unwrap();
        match state.next {
            Some((at, step)) if at <= Instant::now() => {
                state.next = None;
                match step {
                    Step::Test => self.start_test(watch, &mut state),
                    Step::Silent => self.go_silent(watch, &mut state),
                    Step::Dead => {
                        info!("relay still does not answer, closing the link");
                        self.done.cancel();
                    }
                }
            }
            _ => {} // A cell has arrived just now
        }
    }

    /// Asks the relay for a sign of life.
    fn start_test(self: &Arc<Self>, watch: &Watch, state: &mut State) {
        if !state.testing {
            state.testing = true;
            let link = self.clone();
            tokio::spawn(async move {
                link.test().await;
                if let Some(watch) = &link.watch {
                    watch.state.lock().unwrap().testing = false;
                }
            });
        }
        watch.unless_heard(state, SILENT_AFTER, Step::Silent);
    }

    /// Ends the use of the link for new circuits and streams, unless nobody needs an answer.
    fn go_silent(&self, watch: &Watch, state: &mut State) {
        state.next = None;
        state.quiet = !state.due;
        self.lost.store(true, Ordering::Relaxed); // if it ends now
        if state.quiet {
            return;
        }
        if !watch.silent.is_cancelled() {
            debug!(addr = %self.info.addr, "relay does not answer");
            info!("relay does not answer, using a new link from now on");
            (watch.on_silent)();
            watch.silent.cancel();
        }
        watch.unless_heard(state, DEAD_AFTER, Step::Dead);
    }

    /// Notes that a cell has arrived.
    pub(super) fn heard(&self) {
        let Some(watch) = &self.watch else { return };
        let mut state = watch.state.lock().unwrap();
        state.last = (!state.testing).then(Instant::now);
        if state.quiet {
            self.lost.store(false, Ordering::Relaxed);
        }
        (state.due, state.quiet) = (false, false);
        if state.next.take().is_some() {
            watch.alarm.clear();
        }
    }

    /// Has the relay create a circuit, which it does without contacting anybody, and ends that
    /// circuit again. Its answer counts like any other cell. Returns whether there was one
    /// before the link ended.
    async fn test(self: &Arc<Self>) -> bool {
        let Ok((id, mut cells)) = self.register() else { return false };
        let mut create = Cell::new(id.get(), cell::CREATE_FAST);
        rand::rng().fill(&mut create.payload_mut()[..20]);
        self.notify(create);
        let Some(answer) = cells.recv().await else { return false };
        if answer.command() != cell::DESTROY {
            self.notify(Cell::new(id.get(), cell::DESTROY));
        }
        true
    }

    /// Takes 10 seconds, and returns whether the relay had them to answer what was sent to it
    /// before. For this it must answer a test before and one after that time. Somebody on the
    /// way who holds cells back cannot feign that, as cells arrive in order: the answers to the
    /// tests come after the one that they hold back.
    pub(crate) async fn had_time(self: &Arc<Self>) -> bool {
        if !self.test().await {
            return false;
        }
        sleep(Duration::from_secs(10)).await;
        self.test().await
    }
}
