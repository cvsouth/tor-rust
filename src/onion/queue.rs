//! Decides when a client begins to build a circuit, and for which connection.

use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::client::NoEntry;
use super::services::Isolation;
use crate::error::Error;

/// How many circuits a client has built at the same time. One to a target that does not answer in time no
/// longer counts. C Tor has the same limit (`MaxClientCircuitsPending`), but does not count those to
/// introduction and rendezvous points.
const MAX_BUILDS: usize = 32;
/// How many of them can be for one isolation token, so that others can go on when these all take long.
const MAX_TOKEN_BUILDS: usize = 24;
/// How many circuits it takes to connect to a service if none fails.
pub(super) const CONNECT_BUILDS: usize = 3;
/// The wait between attempts to reach a guard while that fails.
const ENTRY_RETRY: Duration = Duration::from_secs(1);

/// How long after it began a build counts that was given up. The builder lets what is in progress go on, and
/// nobody hears when that ends. Without this, an application that keeps asking for services and giving up at
/// once could have circuits built at any rate. Most take less than a second.
const GIVEN_UP_BUILD: Duration = Duration::from_secs(3);

// How fast circuits are built while the guard may count two connections of the client. If such a client creates
// more than 60 circuits at once, and one per interval after that, the guard refuses all of them for an hour or
// more (the DoSCircuitCreation parameters of the consensus).

const GUARD_BURST: u32 = 60;
const BUILD_INTERVAL: Duration = Duration::from_millis(500);
/// Leaves some of [`GUARD_BURST`] for other traffic, and for second attempts of the builder.
const BUILD_BURST: u32 = 40;
/// The part of [`BUILD_BURST`] that one isolation token leaves for others. The rest is enough to connect to 10
/// services without a wait.
const BUILD_RESERVE: u32 = 10;

/// The builds of a client: those in progress, and those that wait for their turn.
///
/// Isolation tokens take turns, so that the many connections of one application do not hold up those of
/// another. A circuit that is built and waits for the service does not count.
pub(super) struct Queue {
    /// In the order of their turns.
    waiting: Vec<Waiting>,
    building: Vec<Building>,
    /// The token that had the last turn.
    last: Option<Isolation>,
    /// The ID of the newest build.
    newest: u64,
    /// When a guard will have forgotten all circuits so far.
    forgotten: Instant,
    /// `None` if the last build got past the guard.
    outage: Option<Outage>,
}

/// The builds of one isolation token that wait.
struct Waiting {
    isolation: Isolation,
    /// In the order in which they came.
    builds: Vec<Turn>,
}

struct Turn {
    build: u64,
    attempt: u64,
    rank: usize,
    begin: oneshot::Sender<()>,
}

struct Building {
    build: u64,
    isolation: Isolation,
    began: Instant,
    /// Set if it was given up.
    until: Option<Instant>,
}

/// The client cannot get past a guard, for example because the computer is offline.
struct Outage {
    /// Why the last build failed.
    error: Error,
    /// The build that is finding out whether the outage is over.
    probe: Option<u64>,
    /// When the next one may do that.
    probe_at: Instant,
}

impl Queue {
    pub(super) fn new() -> Queue {
        Queue {
            waiting: Vec::new(),
            building: Vec::new(),
            last: None,
            newest: 0,
            forgotten: Instant::now(),
            outage: None,
        }
    }

    /// Adds a build, and returns its ID. It may begin when the receiver gets its message. After that, call
    /// [`Queue::ended`] or [`Queue::give_up`].
    ///
    /// `attempt` is lower for those that began earlier, and `before` is how many circuits that attempt has
    /// asked for already. It is `None` if the build only extends a circuit that is there.
    pub(super) fn enter(
        &mut self,
        isolation: &Isolation,
        attempt: u64,
        before: Option<usize>,
    ) -> (u64, oneshot::Receiver<()>) {
        self.newest += 1;
        let (begin, may_begin) = oneshot::channel();
        // Connections finish sooner if they do not all advance together, so among equals the first to arrive is
        // first. But one that needs more circuits than usual, as the service may be gone, comes last.
        let rank = before.map_or(0, |before| before.max(CONNECT_BUILDS));
        let turn = Turn { build: self.newest, attempt, rank, begin };
        match self.waiting.iter_mut().find(|waiting| waiting.isolation == *isolation) {
            Some(waiting) => waiting.builds.push(turn),
            None => self.waiting.push(Waiting { isolation: isolation.clone(), builds: vec![turn] }),
        }
        (self.newest, may_begin)
    }

    /// Notes what has become of a build.
    pub(super) fn ended(&mut self, build: u64, result: Result<(), Error>) {
        self.building.retain(|building| building.build != build);
        let was_probe = self.outage.as_ref().is_some_and(|outage| outage.probe == Some(build));
        match result {
            Err(error) if error.is::<NoEntry>() => {
                let now = Instant::now();
                let (probe, probe_at) = match &self.outage {
                    None => (None, now), // The next guard may work
                    Some(_) if was_probe => (None, now + ENTRY_RETRY),
                    Some(outage) => (outage.probe, outage.probe_at),
                };
                self.outage = Some(Outage { error, probe, probe_at });
            }
            // It may have got past the guard before the outage began.
            Err(_) if !was_probe => {}
            _ => self.outage = None,
        }
    }

    /// Notes that nobody waits for a build any more, or not for its end.
    pub(super) fn give_up(&mut self, build: u64) {
        if let Some(building) = self.building.iter_mut().find(|building| building.build == build) {
            building.until = Some(building.began + GIVEN_UP_BUILD);
            if let Some(outage) = &mut self.outage {
                outage.probe.take_if(|probe| *probe == build);
            }
        }
        for waiting in &mut self.waiting {
            waiting.builds.retain(|turn| turn.build != build);
        }
        self.waiting.retain(|waiting| !waiting.builds.is_empty());
    }

    /// Lets builds begin as far as the limits allow. Returns when to call this again, if nothing happens before.
    /// `limited` is whether the guard may count two connections of the client.
    pub(super) fn next(&mut self, limited: bool) -> Option<Instant> {
        let now = Instant::now();
        self.building.retain(|building| building.until.is_none_or(|until| until > now));
        let mut next = None;
        while self.building.len() < MAX_BUILDS && self.outage.as_ref().is_none_or(|outage| outage.probe.is_none()) {
            let Some(place) = self.next_token() else { break };
            let waiting = &self.waiting[place];
            let turns = waiting.builds.iter().enumerate();
            let (turn, _) = turns.min_by_key(|(_, turn)| (turn.rank, turn.attempt)).expect("there are builds");
            let is_new = waiting.builds[turn].rank > 0;
            let begins = self.begins(&waiting.isolation, limited && is_new, now);
            if begins > now {
                next = Some(begins);
                break;
            }

            let isolation = waiting.isolation.clone();
            let Turn { build, begin, .. } = self.waiting[place].builds.remove(turn);
            if is_new {
                self.waiting[place..].rotate_left(1);
                self.last = Some(isolation.clone());
                self.count(now);
            }
            self.waiting.retain(|waiting| !waiting.builds.is_empty());
            self.building.push(Building { build, isolation, began: now, until: None });
            if let Some(outage) = &mut self.outage {
                outage.probe = Some(build);
            }
            let _ = begin.send(()); // If nobody waits any more, `give_up` is about to be called
        }
        self.building.iter().filter_map(|building| building.until).chain(next).min()
    }

    /// Returns which of those that wait has the next turn, if any can have it. Circuits that are there already
    /// come first, as they cost the guard nothing more. Otherwise the token that had the last turn only gets it
    /// if no other can.
    fn next_token(&self) -> Option<usize> {
        let building =
            |isolation: &Isolation| self.building.iter().filter(|build| build.isolation == *isolation).count();
        let waiting = self.waiting.iter().enumerate();
        let next = waiting.filter(|(_, waiting)| building(&waiting.isolation) < MAX_TOKEN_BUILDS).min_by_key(
            |(_, waiting)| match self.last.as_ref() == Some(&waiting.isolation) {
                _ if waiting.builds.iter().any(|turn| turn.rank == 0) => 0,
                false => 1,
                true => 2,
            },
        );
        next.map(|(place, _)| place)
    }

    /// Returns when the next turn is, if that is for the token. `limited` is whether the limits of the guard
    /// apply to it.
    fn begins(&self, isolation: &Isolation, limited: bool, now: Instant) -> Instant {
        let mut begins = now;
        if limited {
            let burst = match self.last.as_ref() == Some(isolation) {
                true => BUILD_BURST - BUILD_RESERVE, // No other is waiting
                false => BUILD_BURST,
            };
            begins += self.forgotten.saturating_duration_since(now).saturating_sub((burst - 1) * BUILD_INTERVAL);
        }
        self.outage.as_ref().map_or(begins, |outage| begins.max(outage.probe_at))
    }

    /// Counts a new circuit as a guard does, which counts also while it has only one connection of the client.
    fn count(&mut self, now: Instant) {
        self.forgotten = (self.forgotten.max(now) + BUILD_INTERVAL).min(now + GUARD_BURST * BUILD_INTERVAL);
    }

    /// Returns why an attempt has to wait for its next circuit, if it does.
    pub(super) fn why_waiting(&self, attempt: u64) -> Option<Error> {
        self.waiting.iter().flat_map(|waiting| &waiting.builds).find(|turn| turn.attempt == attempt)?;
        Some(match &self.outage {
            Some(outage) => outage.error.clone(),
            None => Error::msg("too many onion services are being connected to"),
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    type Begin = oneshot::Receiver<()>;

    fn token(name: impl ToString) -> Isolation {
        Some(name.to_string().into())
    }

    /// Returns the IDs of those that may begin, and takes them out.
    fn begun(builds: &mut Vec<(u64, Begin)>) -> Vec<u64> {
        builds.extract_if(.., |(_, begin)| begin.try_recv().is_ok()).map(|(build, _)| build).collect()
    }

    fn no_entry() -> Result<(), Error> {
        Err(Error::msg("no network").marked(NoEntry))
    }

    #[tokio::test(start_paused = true)]
    async fn tokens_take_turns() {
        let mut queue = Queue::new();
        // The first has all places that one can have, and the others are the rest.
        let mut first: Vec<_> = (0..30).map(|attempt| queue.enter(&token("a"), attempt, Some(0))).collect();
        assert_eq!(queue.next(false), None);
        let running = begun(&mut first);
        assert_eq!(running, Vec::from_iter(1..=24));
        let mut others: Vec<_> = (0..8).map(|n| queue.enter(&token(n), 100, Some(0))).collect();
        queue.next(false);
        assert_eq!(begun(&mut others).len(), 8);

        // Each turn takes the place of a build that has ended.
        let mut waiting: Vec<_> = [("b", 7), ("b", 8), ("c", 9), ("a", 1), ("d", 5)]
            .map(|(name, n)| queue.enter(&token(name), n, Some(0)))
            .into();
        let ids: Vec<_> = waiting.iter().map(|(build, _)| *build).collect();
        let mut turns = Vec::new();
        for build in &running[..11] {
            queue.ended(*build, Ok(()));
            queue.next(false);
            turns.extend(begun(&mut first).into_iter().chain(begun(&mut waiting)));
        }
        // That of attempt 1 comes before those of its token that began later.
        assert_eq!(turns, [ids[3], ids[0], ids[2], ids[4], 25, ids[1], 26, 27, 28, 29, 30]);
    }

    /// Of the builds of one token, those for circuits that are there come first, and those of attempts that had
    /// their share last.
    #[tokio::test(start_paused = true)]
    async fn order_of_one_token() {
        let mut queue = Queue::new();
        let mut builds: Vec<_> =
            [(1, Some(5)), (2, Some(4)), (3, Some(2)), (4, Some(0)), (5, Some(3)), (6, None), (3, None)]
                .map(|(attempt, before)| queue.enter(&None, attempt, before))
                .into();
        queue.outage = Some(Outage { error: Error::new(NoEntry), probe: None, probe_at: Instant::now() });
        let mut order = Vec::new();
        while !builds.is_empty() {
            queue.next(false); // One at a time finds out whether the outage is over
            let build = begun(&mut builds);
            assert_eq!(build.len(), 1);
            queue.give_up(build[0]);
            order.extend(build);
        }
        assert_eq!(order, [7, 6, 3, 4, 5, 2, 1]);
    }

    /// A circuit that the guard has created already waits neither for the limits of the guard nor for the turns of
    /// others, but counts as one that is being built.
    #[tokio::test(start_paused = true)]
    async fn begun_circuits_do_not_wait() {
        let mut queue = Queue::new();
        let mut others: Vec<_> = (0..100).map(|n| queue.enter(&token(n), n, Some(0))).collect();
        let mut turns = 0;
        while turns < 40 {
            queue.next(true);
            for build in begun(&mut others) {
                queue.ended(build, Ok(()));
                turns += 1;
            }
        }
        assert_eq!(queue.next(true), Some(Instant::now() + BUILD_INTERVAL));
        assert!(begun(&mut others).is_empty());

        let forgotten = queue.forgotten;
        let mut builds: Vec<_> = (0..30).map(|_| queue.enter(&token(99), 99, None)).collect();
        queue.next(true);
        assert_eq!(begun(&mut builds).len(), 24);
        assert_eq!(queue.forgotten, forgotten, "the guard has counted them already");
        advance(BUILD_INTERVAL).await;
        queue.next(true);
        assert_eq!(begun(&mut others).len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn outages() {
        let mut queue = Queue::new();
        let start = Instant::now();
        let mut builds: Vec<_> = (0..10).map(|attempt| queue.enter(&None, attempt, Some(0))).collect();
        queue.next(false);
        assert_eq!(begun(&mut builds).len(), 10);
        let mut enter = |queue: &mut Queue| builds.push(queue.enter(&None, 20, Some(0)));
        (0..5).for_each(|_| enter(&mut queue));
        assert!(queue.why_waiting(20).unwrap().to_string().contains("too many"));

        // The first failure can be the fault of that guard, so there is no wait until the next attempt.
        queue.ended(1, no_entry());
        assert!(queue.why_waiting(20).unwrap().is::<NoEntry>());
        assert_eq!(queue.next(false), None);
        assert_eq!(begun(&mut builds), [11]);
        // Those that began before the outage do not count as attempts to end it.
        queue.ended(2, no_entry());
        queue.ended(3, Err(Error::msg("the target does not answer")));
        assert_eq!((queue.next(false), begun(&mut builds)), (None, vec![]));

        queue.ended(11, no_entry());
        assert_eq!(queue.next(false), Some(start + SECOND));
        queue.ended(4, no_entry());
        assert_eq!(queue.next(false), Some(start + SECOND), "the wait does not begin again");
        advance(SECOND).await;
        assert_eq!((queue.next(false), begun(&mut builds)), (None, vec![12]));
        // Nobody waits for that one any more, so the next one does the same at once.
        queue.give_up(12);
        assert_eq!((queue.next(false), begun(&mut builds)), (Some(start + 4 * SECOND), vec![13]));
        // It got past the guard.
        queue.ended(13, Err(Error::msg("the target does not answer")));
        queue.next(false);
        assert_eq!(begun(&mut builds), [14, 15]);
        assert!(queue.why_waiting(20).is_none());

        // Another circuit can be the first to show that the network is back.
        queue.ended(14, no_entry());
        let mut builds: Vec<_> = (0..3).map(|_| queue.enter(&None, 20, Some(0))).collect();
        queue.next(false);
        assert_eq!(begun(&mut builds), [16]);
        queue.ended(5, Ok(()));
        queue.next(false);
        assert_eq!(begun(&mut builds), [17, 18]);
        // What was to find out about that outage says nothing about the next.
        queue.ended(15, no_entry());
        let mut builds: Vec<_> = (0..2).map(|_| queue.enter(&None, 20, Some(0))).collect();
        queue.next(false);
        assert_eq!(begun(&mut builds), [19]);
        queue.ended(16, Err(Error::msg("the target does not answer")));
        queue.next(false);
        assert!(begun(&mut builds).is_empty());
    }

    /// Builds that were given up count for 3 seconds after they began.
    #[tokio::test(start_paused = true)]
    async fn builds_that_were_given_up() {
        let mut queue = Queue::new();
        let start = Instant::now();
        let mut builds: Vec<_> = (0..40).map(|attempt| queue.enter(&token("a"), attempt, Some(0))).collect();
        queue.next(false);
        let running = begun(&mut builds);
        advance(SECOND).await;
        running.iter().for_each(|build| queue.give_up(*build));
        queue.give_up(builds[0].0); // This one has not begun
        assert_eq!((queue.next(false), begun(&mut builds)), (Some(start + 3 * SECOND), vec![]));
        assert!(queue.why_waiting(24).is_none());
        advance(2 * SECOND).await;
        assert_eq!((queue.next(false), begun(&mut builds).len()), (None, 15));

        // One that has gone on for longer counts no more at all.
        let mut builds: Vec<_> = (0..40).map(|attempt| queue.enter(&token("a"), attempt, Some(0))).collect();
        queue.next(false);
        assert_eq!(begun(&mut builds).len(), 9);
        advance(3 * SECOND).await;
        (26..=40).for_each(|build| queue.give_up(build));
        assert_eq!((queue.next(false), begun(&mut builds).len()), (None, 15));
    }
}
