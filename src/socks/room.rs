//! Limits how many connections there are at once.
//!
//! When all places are taken and another connection needs one, this looks for those that nobody uses
//! any more. A web page can leave behind as many as it likes, by starting uploads and ending them
//! again.
//!
//! But an application that has closed its connection may still want the rest of the upload to
//! arrive: an FTP client closes it at the end of a file, and waits on another connection for the
//! server to say that it has the file. If the rest is lost, neither of them notices. So a few such
//! uploads have as much time as others.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::sockets::{self, Ends};
use super::upload::{App, Further, Owner, STALLED_LIMIT, Upload};
use crate::internal::warnlimit::WarnLimit;

/// How many uploads of closed connections a user can have before they make room. FTP clients send up
/// to 10 files at once.
const MANY_CLOSED: usize = 20;
/// How long a connection can go without a complete request then. Applications send it at once, but
/// browsers also open connections that they may need.
const REQUEST_PATIENCE: Duration = Duration::from_secs(3);
/// How long one of many uploads of closed connections can have stood still before it makes room at
/// once. Before others do, the server looks for one that has.
const CLOSED_PATIENCE: Duration = Duration::from_secs(1);
/// When the server looks at another connection as well. A look takes a millisecond, but it has no
/// result if the application is there and sends nothing.
const LOOK_TIME: Duration = Duration::from_millis(5);
/// How long to wait if there is nothing to be done.
const RETRY: Duration = Duration::from_secs(1);

/// The places for connections.
pub(super) struct Places {
    limit: usize,
    free: Arc<Semaphore>,
    taken: Mutex<Vec<Weak<Place>>>,
    further: Arc<Further>,
    /// When the system can be asked again. Whoever looks for room has this locked.
    next_check: tokio::sync::Mutex<Instant>,
    /// See [`sockets::SOCKET_TABLE`].
    pub(super) socket_table: String,
    warnings: WarnLimit,
}

/// The place of a connection, which is free again when this is dropped.
pub(super) struct Place {
    since: Instant,
    ends: Option<Ends>,
    /// Cancelled to end the connection, so that another one can have its place.
    pub(super) end: CancellationToken,
    /// What the application sends after its request. It is not set before that is complete.
    upload: OnceLock<Upload>,
    further: Arc<Further>,
    _permit: OwnedSemaphorePermit,
}

impl Place {
    /// Notes that the request is complete, and what follows it: see [`Upload::new`].
    pub(super) fn begin_upload(&self, owner: Owner, first: Vec<u8>, left: Option<u64>) -> &Upload {
        self.upload.get_or_init(|| Upload::new(owner, self.further.clone(), first, left))
    }
}

impl Places {
    pub(super) fn new(limit: usize) -> Places {
        Places {
            limit,
            free: Arc::new(Semaphore::new(limit)),
            taken: Mutex::default(),
            further: Arc::default(),
            next_check: tokio::sync::Mutex::new(Instant::now()),
            socket_table: sockets::SOCKET_TABLE.to_owned(),
            warnings: WarnLimit::default(),
        }
    }

    /// Takes a place for a connection. While there is none, this looks for one that can be freed.
    pub(super) async fn take(&self, ends: Option<Ends>) -> Arc<Place> {
        let permit = match self.free.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => self.wait().await,
        };
        let place = Arc::new(Place {
            since: Instant::now(),
            ends,
            end: CancellationToken::new(),
            upload: OnceLock::new(),
            further: self.further.clone(),
            _permit: permit,
        });
        let mut taken = self.taken.lock().unwrap();
        taken.retain(|place| place.strong_count() > 0);
        taken.push(Arc::downgrade(&place));
        place
    }

    async fn wait(&self) -> OwnedSemaphorePermit {
        const REASON: &str = "too many connections: new ones wait until another ends";
        if self.warnings.allow(REASON) {
            warn!(limit = self.limit, "{REASON}");
        }
        let mut free = pin!(self.free.clone().acquire_owned());
        loop {
            let wait = self.make_room().await;
            tokio::select! {
                biased;
                permit = &mut free => return permit.expect("it is never closed"),
                () = sleep(wait) => {}
            }
        }
    }

    /// Ends a connection that nobody uses any more. If this knows of none, it tries to find one. A
    /// connection whose application is there is left alone, except for an upload that has stalled.
    /// Returns when to call it again if there is no place by then.
    async fn make_room(&self) -> Duration {
        let mut next_check = self.next_check.lock().await;
        let taken: Vec<_> = self.taken.lock().unwrap().iter().filter_map(Weak::upgrade).collect();
        let taken: Vec<_> = taken.iter().filter(|place| !place.end.is_cancelled()).collect();

        let (mut there, mut unknown, mut closed, mut stalled) = (vec![], vec![], vec![], vec![]);
        for &place in &taken {
            let Some(upload) = place.upload.get() else { continue };
            let waiting = |time| Waiting { place, owner: &upload.owner, time };
            match upload.app() {
                App::There => there.push(&upload.owner),
                App::Unknown(looked) => unknown.push(waiting(looked)),
                App::Closed(stood_still) => closed.push(waiting(stood_still)),
            }
            stalled.push(waiting(upload.waited()));
        }

        let surplus = surplus(&closed, &there);
        if let Some(surplus) = surplus.filter(|surplus| surplus.time >= CLOSED_PATIENCE) {
            surplus.place.end.cancel();
            return LOOK_TIME;
        }
        let without_request = taken.iter().filter(|place| place.upload.get().is_none());
        if let Some(oldest) = without_request.min_by_key(|place| place.since)
            && oldest.since.elapsed() >= REQUEST_PATIENCE
        {
            oldest.end.cancel();
            return LOOK_TIME;
        }
        let wait = match self.find_closed(&mut next_check, &unknown).await {
            Found::Closed => return Duration::ZERO,
            Found::Perhaps => return LOOK_TIME,
            Found::Nothing(wait) => wait,
        };
        if let Some(surplus) = surplus {
            surplus.place.end.cancel();
            return LOOK_TIME;
        }
        if let Some(worst) = worst(&stalled, STALLED_LIMIT).filter(|worst| worst.time >= STALLED_LIMIT) {
            worst.place.end.cancel();
            debug!("ended a connection whose upload had stalled, to make room for another");
            return RETRY;
        }
        wait
    }

    /// Finds out which of the applications have closed their connections, or begins to.
    async fn find_closed(&self, next_check: &mut Instant, unknown: &[Waiting<'_>]) -> Found {
        let start = Instant::now();
        if unknown.is_empty() {
            return Found::Nothing(RETRY);
        }
        if start < *next_check {
            return Found::Nothing(RETRY.min(*next_check - start));
        }
        let connections: Vec<_> = unknown.iter().map(|waiting| waiting.place.ends).collect();
        let table = self.socket_table.clone();
        let check = spawn_blocking(move || {
            let table = std::fs::read_to_string(table).unwrap_or_default();
            sockets::are_open(&table, &connections)
        });
        let open = check.await.unwrap_or_else(|_| vec![None; unknown.len()]);
        // That can take 50 ms if the computer has many sockets, so spend a tenth of the time on it.
        *next_check = Instant::now() + 9 * start.elapsed();

        let mut found = Found::Nothing(RETRY);
        let mut untold = Vec::new();
        for (waiting, open) in unknown.iter().zip(open) {
            match open {
                Some(true) => {}
                Some(false) => {
                    waiting.place.upload.get().inspect(|upload| upload.gone.cancel());
                    found = Found::Closed;
                }
                None => untold.push(*waiting),
            }
        }
        if let Found::Nothing(_) = found
            && let Some(worst) = worst(&untold, Duration::from_nanos(1))
            && self.further.allows_look()
        {
            worst.place.upload.get().inspect(|upload| upload.look());
            found = Found::Perhaps;
        }
        found
    }
}

/// What [`Places::find_closed`] has found.
enum Found {
    /// A connection that its application has closed.
    Closed,
    /// One that may be closed, which shows soon.
    Perhaps,
    /// Nothing, and it can look again after some time.
    Nothing(Duration),
}

/// An upload, and for how long it has been in some state.
#[derive(Clone, Copy)]
struct Waiting<'a> {
    place: &'a Arc<Place>,
    owner: &'a Owner,
    time: Duration,
}

/// Returns the upload that has waited longest: of those of the user, and then of the host, whose
/// uploads have waited longest in all. So uploads of others are left out of it, even if that means
/// that a new connection has to wait. How long one has waited beyond the limit makes no difference
/// to the sum, as that can be hours.
fn worst<'a>(uploads: &[Waiting<'a>], limit: Duration) -> Option<Waiting<'a>> {
    let (mut users, mut hosts) = (HashMap::new(), HashMap::new());
    for upload in uploads {
        let time = upload.time.min(limit);
        *users.entry(&upload.owner.isolation).or_insert(Duration::ZERO) += time;
        *hosts.entry(upload.owner).or_insert(Duration::ZERO) += time;
    }
    uploads.iter().copied().max_by_key(|upload| (users[&upload.owner.isolation], hosts[upload.owner], upload.time))
}

/// Returns one of the uploads whose applications have closed the connection, if a user has more than
/// [`MANY_CLOSED`] of them: one for a host that has so many too, or else for one to which nobody has
/// another connection, on which an application could wait for the end of the upload. Of these, it is
/// the one that has not got on for longest.
fn surplus<'a>(closed: &[Waiting<'a>], there: &[&Owner]) -> Option<Waiting<'a>> {
    let (mut users, mut hosts) = (HashMap::new(), HashMap::new());
    for upload in closed {
        *users.entry(&upload.owner.isolation).or_insert(0) += 1;
        *hosts.entry(upload.owner).or_insert(0) += 1;
    }
    let used: HashSet<_> = there.iter().copied().collect();
    let many = closed.iter().copied().filter(|upload| users[&upload.owner.isolation] > MANY_CLOSED);
    many.max_by_key(|upload| {
        let host = hosts[upload.owner].max(MANY_CLOSED);
        (users[&upload.owner.isolation], host, Reverse(used.contains(upload.owner)), upload.time)
    })
}

#[cfg(test)]
mod tests;
