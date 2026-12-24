//! A builder for tests, whose circuits nobody answers on.

use std::sync::Weak;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::cell;
use crate::circuit::Setup;
use crate::error::bail;
use crate::link::Share;
use crate::link::testing::{FakeRelay, settle};

/// The only port that no exit allows.
pub(crate) const NO_EXIT: u16 = 6667;

/// How long a build takes, and which ports the exit allows. The build fails if that is `None`.
pub(crate) type Plan = (Duration, Option<Vec<u16>>);

/// Builds circuits as a function says, which gets the number of the build, beginning with 0, and
/// the port.
#[derive(Clone)]
pub(crate) struct Script(Arc<Inner>);

struct Inner {
    link: Share,
    plan: Box<dyn Fn(usize, Option<u16>) -> Plan + Send + Sync>,
    builds: Arc<Mutex<Vec<Build>>>,
    /// See [`Script::make_stale`].
    stale: Arc<AtomicUsize>,
}

/// A build that was started.
#[derive(Clone)]
pub(crate) struct Build {
    pub(crate) port: Option<u16>,
    pub(crate) start: Instant,
    /// When it is over.
    pub(crate) end: Instant,
    pub(crate) circuit: Weak<Circuit>,
    /// The ports that its exit allows.
    pub(crate) allows: Vec<u16>,
    id: u32,
    /// When the relay heard that the circuit has ended.
    pub(crate) closed: Option<Instant>,
}

/// Returns what an exit allows that allows nothing but what it was chosen for.
pub(crate) fn only(port: Option<u16>) -> Option<Vec<u16>> {
    Some(port.map_or(vec![80, 443], |port| vec![port]))
}

/// Returns a request for a stream. `isolation` is empty if there is none.
pub(crate) fn request(host: impl Into<String>, port: u16, isolation: &str) -> Request {
    let isolation = (!isolation.is_empty()).then(|| isolation.to_owned());
    Request { host: host.into(), port: Some(port), isolation, avoid: Vec::new() }
}

impl Script {
    pub(crate) async fn new(plan: impl Fn(usize, Option<u16>) -> Plan + Send + Sync + 'static) -> Script {
        let (link, mut from, to) = FakeRelay::new().link().await;
        let builds = Arc::new(Mutex::new(Vec::<Build>::new()));
        let seen = builds.clone();
        tokio::spawn(async move {
            let _open = to;
            while let Ok(cell) = from.cell().await {
                if cell.command() == cell::DESTROY {
                    let mut builds = seen.lock().unwrap();
                    let build = builds.iter_mut().rfind(|build| build.id == cell.circuit()).unwrap();
                    build.closed = Some(Instant::now());
                }
            }
        });
        Script(Arc::new(Inner { link: link.into(), plan: Box::new(plan), builds, stale: Arc::default() }))
    }

    pub(crate) fn pool(&self, size: usize, max_extra: usize) -> Pool {
        Pool::with_limits(self.clone(), size, max_extra)
    }

    /// Returns all builds that were started.
    pub(crate) fn builds(&self) -> Vec<Build> {
        self.0.builds.lock().unwrap().clone()
    }

    /// Returns how many builds were started for ports other than the web's.
    pub(crate) fn builds_for_ports(&self) -> usize {
        self.builds().iter().filter(|build| build.port.is_some()).count()
    }

    /// Returns how many circuits are open.
    pub(crate) async fn open(&self) -> usize {
        settle().await;
        self.builds().iter().filter(|build| build.id != 0 && build.closed.is_none()).count()
    }

    /// Ends all circuits, as when the link breaks.
    pub(crate) fn end_all(&self) {
        let circuits: Vec<_> = self.builds().iter().filter_map(|build| build.circuit.upgrade()).collect();
        circuits.iter().for_each(|circuit| circuit.destroy());
    }

    /// Has the first circuits take no streams, as when the link does not respond.
    pub(crate) fn make_stale(&self, count: usize) {
        self.0.stale.store(count, Ordering::Relaxed);
    }

    /// Reports whether nobody else has the builder any more. That includes builds.
    pub(crate) fn is_unused(&self) -> bool {
        Arc::strong_count(&self.0) == 1
    }
}

impl Builder for Script {
    async fn build(&self, port: Option<u16>) -> Result<(Arc<Circuit>, Allows)> {
        let n = self.0.builds.lock().unwrap().len();
        let (takes, allows) = (self.0.plan)(n, port);
        let start = Instant::now();
        let end = start + takes;
        let build = Build { port, start, end, circuit: Weak::new(), allows: Vec::new(), id: 0, closed: None };
        self.0.builds.lock().unwrap().push(build);
        if !takes.is_zero() {
            sleep(takes).await;
        }
        let Some(allows) = allows else { bail!("the relay does not answer") };
        let (mut setup, id) = Setup::unanswered(&self.0.link);
        let stale = self.0.stale.clone();
        setup.set_superseded(move || n < stale.load(Ordering::Relaxed));
        let circuit = setup.finish();
        let build = &mut self.0.builds.lock().unwrap()[n];
        (build.circuit, build.allows, build.id) = (Arc::downgrade(&circuit), allows.clone(), id);
        Ok((circuit, Box::new(move |port| allows.contains(&port))))
    }

    fn has_exit(&self, port: u16) -> bool {
        port != NO_EXIT
    }
}
