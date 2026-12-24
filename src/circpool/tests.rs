use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use jiff::SignedDuration;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::time::timeout;
use tracing::field::Field;

use super::testing::{Build, NO_EXIT, Script, only, request};
use super::*;
use crate::internal::clock::fake;
use crate::link::testing::settle;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
/// The limit for a call that must not have to wait.
const AT_ONCE: Duration = Duration::from_millis(1);

/// Returns a builder that takes no time. Its exits allow nothing but what they were chosen for.
async fn quick() -> Script {
    Script::new(|_, port| (Duration::ZERO, only(port))).await
}

async fn assign(pool: &Pool, request: &Request) -> Arc<Circuit> {
    let result = pool.assign(request, 10 * SECOND).await;
    result.unwrap_or_else(|err| panic!("{}:{:?} of {:?}: {err}", request.host, request.port, request.isolation))
}

/// Asks for circuits for all of them at the same time.
async fn assign_all(pool: &Arc<Pool>, requests: &[Request], limit: Duration) -> Vec<Result<Arc<Circuit>>> {
    let calls = requests.iter().cloned().map(|request| {
        let pool = pool.clone();
        tokio::spawn(async move { pool.assign(&request, limit).await })
    });
    let mut results = Vec::new();
    for call in calls.collect::<Vec<_>>() {
        results.push(call.await.unwrap());
    }
    results
}

/// Returns requests for the web of that many isolated sessions.
fn sessions(count: usize) -> Vec<Request> {
    (0..count).map(|i| request("a.com", 443, &format!("session {i}"))).collect()
}

fn same(a: &Arc<Circuit>, b: &Arc<Circuit>) -> bool {
    Arc::ptr_eq(a, b)
}

fn count_different<'a>(circuits: impl IntoIterator<Item = &'a Arc<Circuit>>) -> usize {
    circuits.into_iter().map(Arc::as_ptr).collect::<HashSet<_>>().len()
}

/// A stream that is open until this is dropped.
struct Stream(Arc<Circuit>, u16);

impl Stream {
    fn open(circuit: &Arc<Circuit>) -> Stream {
        Stream(circuit.clone(), circuit.open_stream().unwrap().id)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.0.close_stream(self.1, &[1]);
    }
}

// Streams without isolation

/// Hosts have different circuits while there are enough, and share those few after that. Each one
/// stays where it is while that circuit does.
#[tokio::test(start_paused = true)]
async fn hosts_share_a_few_circuits() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = Arc::new(script.pool(3, 64));
    let start = Instant::now();
    let requests: Vec<_> = (0..60).map(|i| request(format!("{i}.com"), 443, "")).collect();
    let circuits: Vec<_> = assign_all(&pool, &requests, 10 * SECOND).await.into_iter().map(Result::unwrap).collect();
    assert_eq!(start.elapsed(), SECOND);
    assert_eq!(count_different(&circuits), 3);
    assert_eq!(count_different(&circuits[..3]), 3);
    // Which one others get is random. A web page could have an even distribution favour one.
    assert_eq!(count_different(&circuits[3..]), 3);
    assert!(circuits[3..].chunks(3).any(|three| count_different(three) < 3));
    for (request, circuit) in requests.iter().zip(&circuits) {
        assert!(same(&assign(&pool, request).await, circuit), "{} has moved", request.host);
    }

    circuits[0].destroy();
    for (request, circuit) in requests.iter().zip(&circuits) {
        let now = assign(&pool, request).await;
        assert!(!now.has_ended());
        assert_eq!(same(&now, circuit), !same(circuit, &circuits[0]), "{}", request.host);
    }
}

/// A host does not wait for a circuit of its own for long if there is another one, and nobody else
/// waits for it.
#[tokio::test(start_paused = true)]
async fn hosts_share_if_a_new_circuit_takes_too_long() {
    let script = Script::new(|n, port| (if n == 0 { SECOND } else { HOUR }, only(port))).await;
    let pool = script.pool(2, 64);
    let host = |name| request(name, 443, "");
    let (first, start) = (assign(&pool, &host("a.com")).await, Instant::now());

    let (b, a) = (host("b.com"), host("a.com"));
    let (shared, own) = tokio::join!(pool.assign(&b, ASSIGN_TIMEOUT), pool.assign(&a, AT_ONCE));
    assert!(same(&own.unwrap(), &first));
    assert!(same(&shared.unwrap(), &first));
    assert_eq!(start.elapsed(), SHARE_AFTER);
    // One that would give up sooner shares then.
    assert!(same(&pool.assign(&host("c.com"), SECOND).await.unwrap(), &first));
    assert_eq!(start.elapsed(), SHARE_AFTER + SECOND);

    // Isolated ones must not share.
    let start = Instant::now();
    let err = pool.assign(&request("b.com", 443, "alice"), ASSIGN_TIMEOUT).await.unwrap_err();
    assert_eq!(err.to_string(), "no circuits available: builds in progress: 2");
    assert_eq!(start.elapsed(), ASSIGN_TIMEOUT);

    // Nor does anybody share a circuit that has become too old in the meantime.
    sleep(10 * MINUTE - 3 * SHARE_AFTER - ASSIGN_TIMEOUT).await;
    let stream = Stream::open(&assign(&pool, &a).await);
    sleep(SHARE_AFTER).await;
    assert!(pool.assign(&host("d.com"), ASSIGN_TIMEOUT).await.is_err());
    assert!(!stream.0.has_ended());
}

// Isolation

/// Streams with different isolation never share a circuit, nor do those with and without. Those
/// with the same one do, whatever their hosts are.
#[tokio::test(start_paused = true)]
async fn sessions_never_share() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = Arc::new(script.pool(2, 64));
    let isolation = |i| if i % 2 == 0 { format!("app {}", i % 20) } else { String::new() };
    let requests: Vec<_> = (0..200).map(|i| request(format!("{}.com", i % 7), 443, &isolation(i))).collect();
    let mut circuits: HashMap<_, Vec<_>> = HashMap::new();
    for (request, circuit) in requests.iter().zip(assign_all(&pool, &requests, 20 * SECOND).await) {
        circuits.entry(&request.isolation).or_default().push(circuit.unwrap());
    }
    assert_eq!(circuits.len(), 11);
    for (isolation, circuits) in &circuits {
        assert_eq!(count_different(circuits), if isolation.is_none() { 2 } else { 1 }, "{isolation:?}");
    }
    assert_eq!(count_different(circuits.values().flatten()), 10 + 2, "some share");
}

/// Nor do they if there is no other circuit.
#[tokio::test(start_paused = true)]
async fn sessions_do_not_fall_back_to_sharing() {
    let script = Script::new(|n, port| (Duration::ZERO, only(port).filter(|_| n == 0))).await;
    let pool = script.pool(1, 64);
    let shared = assign(&pool, &request("a.com", 443, "")).await;
    let err = pool.assign(&request("a.com", 443, "alice"), MINUTE).await.unwrap_err();
    assert_eq!(err.to_string(), "no circuits available: the last build failed: the relay does not answer");
    assert!(same(&assign(&pool, &request("b.com", 443, "")).await, &shared));
}

// The life of a circuit

/// New streams stop using a circuit 10 minutes after the first one, or when it does not respond.
/// It ends a minute after its last stream, as there may still be data on its way.
#[tokio::test(start_paused = true)]
async fn circuits_are_replaced() {
    for (isolation, is_broken) in [("", false), ("alice", false), ("", true), ("alice", true)] {
        let script = quick().await;
        let pool = script.pool(1, 64);
        let request = request("a.com", 443, isolation);
        let first = assign(&pool, &request).await;
        let (stream, another) = (Stream::open(&first), Stream::open(&first));
        for _ in 0..3 {
            sleep(3 * MINUTE).await;
            assert!(same(&assign(&pool, &request).await, &first), "using it does not make it younger");
        }
        if is_broken {
            pool.report(&request, &first, Outcome::Broken);
        } else {
            sleep(MINUTE - SECOND).await;
            assert!(same(&assign(&pool, &request).await, &first));
            sleep(SECOND).await;
        }
        let second = assign(&pool, &request).await;
        assert!(!same(&second, &first), "{isolation}, {is_broken}");

        drop(another);
        sleep(10 * MINUTE - TIDY_INTERVAL).await;
        assert!(!first.has_ended(), "it has a stream");
        assert!(!second.has_ended());
        drop(stream);
        sleep(MINUTE - SECOND).await;
        assert!(!first.has_ended());
        assert!(second.has_ended(), "nobody has opened a stream on it");
        sleep(SECOND + TIDY_INTERVAL).await;
        assert!(first.has_ended());
    }
}

/// Time in which the computer was suspended counts too. A clock that is set back does no harm.
#[tokio::test(start_paused = true)]
async fn circuits_get_older_while_the_computer_is_suspended() {
    let _reset = fake::set("2026-01-02T03:04:05Z".parse().unwrap());
    let pool = quick().await.pool(1, 64);
    let request = request("a.com", 443, "");
    let circuit = assign(&pool, &request).await;
    for (jump, minutes, is_same) in [(-60, 5, true), (60 + 4, 0, true), (1, 0, false)] {
        fake::jump(SignedDuration::from_mins(jump));
        sleep(minutes * MINUTE).await;
        assert_eq!(same(&assign(&pool, &request).await, &circuit), is_same, "{jump}");
    }
    let circuit = assign(&pool, &request).await;
    fake::jump(SignedDuration::from_mins(-60));
    sleep(10 * MINUTE).await;
    assert!(!same(&assign(&pool, &request).await, &circuit));
}

/// New streams go on none of the circuits that take no more, whether these are in use or ready.
/// Streams that are open stay there.
#[tokio::test(start_paused = true)]
async fn circuits_that_take_no_streams_are_replaced() {
    let script = quick().await;
    let pool = script.pool(3, 64);
    let mut requests = vec![request("a.com", 443, ""), request("b.com", 443, ""), request("a.com", 443, "x")];
    let mut streams = Vec::new();
    for request in &requests {
        streams.push(Stream::open(&assign(&pool, request).await));
    }
    settle().await; // Until there are ready ones again
    script.make_stale(script.builds().len());
    requests.extend([request("c.com", 443, ""), request("b.com", 443, "y")]);
    let mut shared = Vec::new();
    for request in &requests {
        let circuit = pool.assign(request, AT_ONCE).await.unwrap();
        assert!(circuit.accepts_streams(), "{}", request.host);
        if request.isolation.is_none() {
            shared.push(circuit);
        }
    }
    assert_eq!(count_different(&shared), 3, "the old ones still count");
    sleep(HOUR).await;
    assert!(streams.iter().all(|stream| !stream.0.has_ended()));
}

/// Circuits that have ended are replaced before anybody asks for one. But that takes a moment, so
/// that a relay which ends all of them does not have the client build one after the other.
#[tokio::test(start_paused = true)]
async fn circuits_that_end_are_replaced() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = script.pool(3, 64);
    let request = request("a.com", 443, "");
    assign(&pool, &request).await;
    sleep(MINUTE).await;
    assert_eq!((script.open().await, script.builds().len()), (3, 3));
    script.end_all();
    assert_eq!(script.open().await, 0);
    sleep(TIDY_INTERVAL + SECOND).await;
    assert_eq!((script.open().await, script.builds().len()), (3, 6));

    // A call does not wait for that. It has all of them replaced at once, also if it gets one that is
    // in use: every call counts as use.
    script.end_all();
    let start = Instant::now();
    let circuit = assign(&pool, &request).await;
    assert_eq!(start.elapsed(), SECOND);
    let open: Vec<_> = script.builds().iter().filter_map(|build| build.circuit.upgrade()).collect();
    open.iter().filter(|other| !same(other, &circuit)).for_each(|other| other.destroy());
    assert_eq!(script.open().await, 1);
    assert!(same(&assign(&pool, &request).await, &circuit));
    sleep(SECOND).await;
    assert_eq!(script.open().await, 3);

    sleep(MINUTE).await;
    let before = script.builds().len();
    for _ in 0..600 {
        script.end_all();
        sleep(SECOND / 10).await;
    }
    let built = script.builds().len() - before;
    assert!((3 * 11..=3 * 13).contains(&built), "{built} circuits in a minute");
}

/// Without use, circuits are kept ready for 30 to 60 minutes and not replaced in that time. After
/// that there are none until the next call.
#[tokio::test(start_paused = true)]
async fn unused_pools_have_no_circuits() {
    let (mut times, mut are_spread) = (Vec::new(), false);
    for _ in 0..5 {
        let script = Script::new(|_, port| (SECOND, only(port))).await;
        let pool = script.pool(3, 64);
        let start = Instant::now();
        sleep(5 * SECOND).await;
        while script.open().await == 3 {
            sleep(SECOND).await;
        }
        times.push(start.elapsed().as_secs() / 60);
        sleep(3 * MINUTE + TIDY_INTERVAL).await;
        assert_eq!(script.open().await, 0);
        are_spread |= script.builds().iter().map(|build| build.closed).collect::<HashSet<_>>().len() > 1;
        sleep(3 * HOUR).await;
        assert_eq!((script.open().await, script.builds().len()), (0, 3));

        for _ in 0..10 {
            assign(&pool, &request("a.com", 443, "")).await;
            sleep(5 * SECOND).await;
            assert_eq!(script.open().await, 3);
            sleep(20 * MINUTE).await;
        }
        assert_eq!(script.open().await, 3);
        let too_old = |at: Instant| at.elapsed() > 64 * MINUTE;
        assert!(!script.builds().iter().any(|build| build.closed.is_none() && too_old(build.end)));
    }
    // Each one can last for up to 5 % longer. That alone is no more than a minute and a half.
    assert!(times.iter().all(|minutes| (30..=63).contains(minutes)), "{times:?}");
    assert!(times.iter().any(|minutes| *minutes > 32), "{times:?}");
    assert!(are_spread, "all end at the same time");
}

/// A stream with new credentials need not wait when other streams have all that they share in use.
/// Only such streams take the spare circuit. The newest circuit is taken first, as in C Tor.
#[tokio::test(start_paused = true)]
async fn one_circuit_is_spare() {
    let script = Script::new(|n, port| (if n < 3 { (3 - n as u32) * SECOND } else { SECOND }, only(port))).await;
    let pool = script.pool(3, 64);
    sleep(5 * SECOND).await;
    let mut shared = Vec::new();
    for (n, host) in ["a.com", "b.com", "c.com"].into_iter().enumerate() {
        let circuit = pool.assign(&request(host, 443, ""), AT_ONCE).await.unwrap();
        assert_eq!(script.builds()[n].circuit.as_ptr(), Arc::as_ptr(&circuit), "{host}");
        shared.push(circuit);
    }
    sleep(5 * SECOND).await;
    for host in ["d.com", "e.com"] {
        let circuit = pool.assign(&request(host, 443, ""), AT_ONCE).await.unwrap();
        assert!(shared.iter().any(|other| same(other, &circuit)));
    }
    assert_eq!(script.builds().len(), 4);
    for (i, login) in ["x", "y"].into_iter().enumerate() {
        let circuit = pool.assign(&request("a.com", 443, login), AT_ONCE).await.unwrap();
        assert!(!shared.iter().any(|other| same(other, &circuit)));
        sleep(5 * SECOND).await;
        assert_eq!(script.builds().len(), 5 + i);
    }
}

// Builds

/// Returns the largest number of builds at the same time.
fn most_builds(script: &Script) -> usize {
    let builds = script.builds();
    let at_the_time = |at| builds.iter().filter(|build| build.start <= at && at < build.end).count();
    builds.iter().map(|build| at_the_time(build.start)).max().unwrap()
}

#[tokio::test(start_paused = true)]
async fn hanging_builds_do_not_hold_up_others() {
    for hanging in 1..=3 {
        let plan = move |n, port| if n < hanging { (MINUTE, None) } else { (SECOND, only(port)) };
        let pool = Arc::new(Script::new(plan).await.pool(3, 64));
        let start = Instant::now();
        assert!(assign_all(&pool, &sessions(8), MINUTE).await.iter().all(Result::is_ok));
        assert!(start.elapsed() <= 3 * SECOND, "{hanging} hang, the others took {:?}", start.elapsed());
    }
}

#[tokio::test(start_paused = true)]
async fn parallel_builds_are_limited() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = Arc::new(script.pool(3, 64));
    assert!(assign_all(&pool, &sessions(60), 5 * SECOND).await.iter().all(Result::is_ok));
    sleep(MINUTE).await;
    assert_eq!(most_builds(&script), 16);
    assert_eq!(script.builds().len(), 60 + 3);
}

/// After a failure there is only one build at a time, with a wait before it. One that hangs does
/// not stop the others.
#[tokio::test(start_paused = true)]
async fn failed_builds_are_not_repeated_all_at_once() {
    let script = Script::new(|n, port| match n {
        0 => (10 * MINUTE, None),
        1..40 => (SECOND / 10, None),
        _ => (SECOND / 10, only(port)),
    });
    let script = script.await;
    let pool = Arc::new(script.pool(3, 64));
    assert!(assign_all(&pool, &sessions(20), 30 * SECOND).await.iter().all(Result::is_err));
    let starts: Vec<_> = script.builds().iter().map(|build| build.start).collect();
    assert!((16 + 5..=16 + 10).contains(&starts.len()), "{} builds in 30 s", starts.len());
    assert!(starts[..16].iter().all(|start| *start == starts[0]));
    let waits: Vec<_> = starts[15..].windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert!(waits[0] >= SECOND / 2 && waits.iter().max().unwrap() <= &(5 * SECOND), "{waits:?}");
    assert!(waits.is_sorted() && waits[3] > waits[0], "{waits:?}");

    while script.builds().len() <= 40 {
        sleep(SECOND).await;
    }
    sleep(SECOND).await;
    assert!(assign_all(&pool, &sessions(8), SECOND).await.iter().all(Result::is_ok), "the outage is over");
}

/// A client without a network does not try to build circuits all the time, but still works soon
/// after the network is back.
#[tokio::test(start_paused = true)]
async fn few_builds_without_a_network() {
    let online = Arc::new(AtomicBool::new(false));
    let is_online = online.clone();
    let plan = move |_, port| if is_online.load(Relaxed) { (SECOND, only(port)) } else { (Duration::ZERO, None) };
    let script = Script::new(plan).await;
    let pool = script.pool(3, 64);
    sleep(30 * MINUTE).await;
    let before = script.builds().len();
    assert!(before <= 45, "{before} builds in half an hour");

    // A call has it try more often.
    let request = request("a.com", 443, "");
    assert!(pool.assign(&request, 30 * SECOND).await.is_err());
    let builds = script.builds().len() - before;
    assert!((5..=10).contains(&builds), "{builds} builds while a call waited for 30 s");

    sleep(10 * MINUTE).await;
    online.store(true, Relaxed);
    assert!(pool.assign(&request, 7 * SECOND).await.is_ok());

    // A call that waits until then gets its circuit, however long that takes.
    script.end_all();
    online.store(false, Relaxed);
    let back = async {
        sleep(24 * HOUR).await;
        online.store(true, Relaxed);
        Instant::now()
    };
    let (circuit, back) = tokio::join!(pool.assign(&request, Duration::MAX), back);
    assert!(circuit.is_ok());
    assert!(back.elapsed() <= 7 * SECOND);
}

/// Failures just after the network is back do not make the pool wait for as long as during the
/// outage.
#[tokio::test(start_paused = true)]
async fn recovers_after_an_outage() {
    let (online, builds) = (Arc::new(AtomicBool::new(false)), AtomicUsize::new(0));
    let is_online = online.clone();
    let script = Script::new(move |_, port| {
        let works = is_online.load(Relaxed) && ![1, 2].contains(&builds.fetch_add(1, Relaxed));
        (Duration::ZERO, only(port).filter(|_| works))
    });
    let script = script.await;
    let _pool = script.pool(3, 64);
    sleep(10 * MINUTE).await;
    let before = script.builds().len();
    online.store(true, Relaxed);
    for _ in 0..61 {
        sleep(SECOND).await;
        if script.open().await > 0 {
            break;
        }
    }
    sleep(5 * SECOND).await;
    assert_eq!(script.open().await, 3);
    assert_eq!(script.builds().len() - before, 3 + 2);
}

/// A circuit that takes no streams when it arrives, or that does not allow what it was built for,
/// counts as a failed build, as does a builder that panics.
#[tokio::test(start_paused = true)]
async fn useless_circuits_count_as_failures() {
    for case in ["takes no streams", "does not allow the port", "panics"] {
        let builds = Arc::new(AtomicUsize::new(0));
        let count = builds.clone();
        let script = Script::new(move |_, _| {
            count.fetch_add(1, Relaxed);
            assert_ne!(case, "panics");
            (Duration::ZERO, Some(if case == "takes no streams" { vec![80, 443] } else { vec![443] }))
        });
        let script = script.await;
        if case == "takes no streams" {
            script.make_stale(usize::MAX);
        }
        let pool = script.pool(3, 64);
        sleep(MINUTE).await;
        let builds = builds.load(Relaxed);
        assert!((3 + 5..=3 + 8).contains(&builds), "{case}: {builds} builds");
        assert_eq!(script.open().await, 0, "{case}");
        let err = pool.assign(&request("a.com", 443, ""), AT_ONCE).await.unwrap_err().to_string();
        assert!(err.contains("the last build failed") && err.contains(case), "{case}: {err}");
    }
}

/// Collects what this module logs.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Log {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("tor_rust::circpool")
    }
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut |field: &Field, value: &dyn std::fmt::Debug| write!(line, " {field}={value:?}").unwrap());
        self.0.lock().unwrap().push(line);
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The error and the log say why there are no circuits, but not who has asked for one. There is a
/// warning once a minute, and one line when that is over.
#[tokio::test(start_paused = true)]
async fn says_why_there_are_no_circuits() {
    let log = Log::default();
    let _guard = tracing::subscriber::set_default(log.clone());
    // While there is only one, tracing takes it that nobody wants what another thread logs first.
    let _second = tracing::Dispatch::new(Log::default());
    let online = Arc::new(AtomicBool::new(false));
    let is_online = online.clone();
    let script = Script::new(move |_, port| (Duration::ZERO, only(port).filter(|_| is_online.load(Relaxed)))).await;
    let pool = Arc::new(script.pool(1, 64));
    let requests = [request("a.example", 443, ""), request("b.example", 443, "")];
    for result in assign_all(&pool, &requests, 70 * SECOND).await {
        let err = result.unwrap_err().to_string();
        assert_eq!(err, "no circuits available: the last build failed: the relay does not answer");
    }
    online.store(true, Relaxed);
    sleep(MINUTE).await;
    let log = std::mem::take(&mut *log.0.lock().unwrap());
    let count = |line: &str| log.iter().filter(|logged| *logged == line).count();
    assert_eq!(count("WARN message=pool: build failed err=the relay does not answer"), 2, "{log:?}");
    assert!(count("DEBUG message=pool: build failed err=the relay does not answer") > 5, "{log:?}");
    assert_eq!(count("INFO message=pool: circuits can be built again"), 1, "{log:?}");
    assert!(!log.iter().any(|line| line.contains("example")), "{log:?}");
}

// Limits

/// Circuits that are not shared are limited if they have no streams. A call for one more waits until
/// the one that was unused for longest can be closed. That is not one that was just given to a
/// stream, or whose last stream has just ended.
#[tokio::test(start_paused = true)]
async fn unused_circuits_are_limited() {
    let script = quick().await;
    let pool = script.pool(1, 2);
    let session = |name: &str| request("a.com", 443, name);
    let mut busy = Vec::new();
    for request in sessions(10) {
        busy.push(Stream::open(&pool.assign(&request, AT_ONCE).await.unwrap()));
    }
    let retired = pool.assign(&session("retired"), AT_ONCE).await.unwrap();
    pool.report(&session("retired"), &retired, Outcome::Broken);
    sleep(SECOND).await;
    let alice = pool.assign(&session("alice"), AT_ONCE).await.unwrap();

    let start = Instant::now();
    let err = pool.assign(&session("bob"), 2 * SECOND).await.unwrap_err();
    assert_eq!(err.to_string(), "no circuits available: too many new circuits at once");
    drop(Stream::open(&alice));
    let bob = assign(&pool, &session("bob")).await;
    assert!(retired.has_ended() && !alice.has_ended());
    assert_eq!(start.elapsed(), 4 * SECOND);
    let carol = assign(&pool, &session("carol")).await;
    assert!(alice.has_ended() && !bob.has_ended());
    assert_eq!(start.elapsed(), 7 * SECOND);

    // If many are no longer used at the same time, those over the limit are closed.
    assert!(!busy.iter().any(|stream| stream.0.has_ended()));
    let spare = 1;
    assert_eq!(script.open().await, 10 + 2 + spare);
    busy.clear();
    sleep(5 * SECOND + TIDY_INTERVAL).await;
    assert_eq!(script.open().await, 2 + spare);
    assert!(bob.has_ended() && carol.has_ended());
}

/// A program that uses a new login for each of many short connections is served, but not with all
/// circuits at once.
#[tokio::test(start_paused = true)]
async fn many_new_sessions_take_turns() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = Arc::new(script.pool(1, 4));
    let results = assign_all(&pool, &sessions(20), ASSIGN_TIMEOUT).await;
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(most_builds(&script), 4 + 1);
}

/// The circuits of long connections, which are still there after they were replaced, leave room for
/// others.
#[tokio::test(start_paused = true)]
async fn long_connections_leave_room() {
    let pool = quick().await.pool(1, 10);
    let mut streams = Vec::new();
    for _ in 0..12 {
        streams.push(Stream::open(&assign(&pool, &request("a.com", 443, "alice")).await));
        sleep(10 * MINUTE).await;
    }
    assert!(pool.assign(&request("a.com", 443, "bob"), AT_ONCE).await.is_ok());
    assert!(!streams.iter().any(|stream| stream.0.has_ended()));
}

/// Uses the budgets up, and returns how many circuits they had for new ports and for other exits.
/// The pool must share one circuit, builds must not take time.
async fn use_up(pool: &Pool) -> (usize, usize) {
    let (mut new_ports, mut other_exits) = (0, 0);
    while pool.assign(&request("ports.com", 10_000 + new_ports, ""), AT_ONCE).await.is_ok() {
        new_ports += 1;
    }
    let refused = request("refused.com", 443, "");
    pool.report(&refused, &assign(pool, &refused).await, Outcome::Refused);
    while let Ok(circuit) = pool.assign(&refused, AT_ONCE).await {
        pool.report(&refused, &circuit, Outcome::Refused);
        other_exits += 1;
    }
    (new_ports.into(), other_exits)
}

/// An application that tries one port after the other gets only so many circuits for that. A stream
/// to yet another port waits for its turn then. The web does not.
#[tokio::test(start_paused = true)]
async fn circuits_for_ports_are_limited() {
    for (isolation, limit) in [("", 8), ("alice", 3 + 8)] {
        let script = quick().await;
        let pool = script.pool(2, 64);
        for port in 1000..1040 {
            let result = pool.assign(&request("a.com", port, isolation), 100 * AT_ONCE).await;
            assert_eq!(result.is_ok(), port < 1000 + limit, "{isolation}: {port}");
            if let Err(err) = result {
                assert_eq!(
                    err.to_string(),
                    "no circuits available: no circuit has an exit that allows this port, and too many were added \
                     for others lately"
                );
            }
        }
        assert_eq!(script.builds_for_ports(), usize::from(limit));
        let start = Instant::now();
        for host in ["a.com", "b.com", "c.com", "d.com"] {
            pool.assign(&request(host, 443, ""), AT_ONCE).await.unwrap();
        }
        pool.assign(&request("a.com", 22, isolation), ASSIGN_TIMEOUT).await.unwrap();
        assert!(start.elapsed() <= 30 * SECOND + LIMIT_RETRY);
    }
}

/// An application that asks again and again for a host that every exit refuses gets only so many
/// circuits for that too, and then an error at once.
#[tokio::test(start_paused = true)]
async fn circuits_for_refused_hosts_are_limited() {
    for (isolation, limit) in [("", 1 + 8), ("alice", 3 + 8)] {
        let script = quick().await;
        let pool = script.pool(1, 64);
        let request = request("a.com", 443, isolation);
        for _ in 0..limit {
            let circuit = pool.assign(&request, AT_ONCE).await.unwrap();
            pool.report(&request, &circuit, Outcome::Refused);
        }
        let start = Instant::now();
        let err = pool.assign(&request, ASSIGN_TIMEOUT).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "no circuit has an exit that takes this destination, and too many were added for others lately"
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(script.builds().len(), limit + 1);
        sleep(30 * SECOND).await;
        assert!(pool.assign(&request, AT_ONCE).await.is_ok());
    }
}

/// An application that keeps trying during an outage gets a circuit soon after it, and no more
/// than that one counts.
#[tokio::test(start_paused = true)]
async fn outages_use_up_no_budget() {
    // Builds fail at once, as without a route, or late, as when nothing answers.
    for delay in [Duration::ZERO, 12 * SECOND] {
        for (isolation, is_refused, left) in [("", false, (7, 8)), ("alice", false, (7, 8)), ("", true, (8, 7))] {
            let online = Arc::new(AtomicBool::new(true));
            let is_online = online.clone();
            let script = Script::new(move |_, port| {
                let takes = if port == Some(22) { delay } else { Duration::ZERO };
                (takes, only(port).filter(|_| is_online.load(Relaxed)))
            });
            let script = script.await;
            let pool = script.pool(1, 64);
            let ssh = request("a.com", 22, isolation);
            let mut streams = Vec::new(); // so that the circuits stay
            if !isolation.is_empty() {
                for port in 1000..1003 {
                    streams.push(Stream::open(&assign(&pool, &request("a.com", port, isolation)).await));
                }
            }
            if is_refused {
                let circuit = pool.assign(&ssh, MINUTE).await.unwrap();
                streams.push(Stream::open(&circuit));
                pool.report(&ssh, &circuit, Outcome::Refused);
            }

            online.store(false, Relaxed);
            for _ in 0..60 {
                assert!(pool.assign(&ssh, 5 * SECOND).await.is_err());
            }
            online.store(true, Relaxed);
            let start = Instant::now();
            while pool.assign(&ssh, 5 * SECOND).await.is_err() {
                sleep(SECOND).await;
                assert!(start.elapsed() <= 2 * delay + 10 * SECOND, "{isolation}, {is_refused}, {delay:?}");
            }
            let now_left = use_up(&pool).await;
            // If builds take long, 30 s can have passed since the one was taken.
            assert!(now_left == left || !delay.is_zero() && now_left == (8, 8), "{isolation}, {delay:?}: {now_left:?}");
        }
    }
}

/// An application does not get more circuits built than the budgets allow if it gives up before
/// they are there.
#[tokio::test(start_paused = true)]
async fn giving_up_does_not_evade_the_budgets() {
    for is_refused in [false, true] {
        let script = Script::new(|_, port| (SECOND, only(port))).await;
        let pool = script.pool(1, 64);
        assign(&pool, &request("b.com", 443, "")).await;
        let start = Instant::now();
        for i in 0..2000 {
            let request = request("a.com", if is_refused { 443 } else { 1000 + i }, "");
            let (result, ()) = tokio::join!(pool.assign(&request, SECOND / 10), sleep(SECOND / 10));
            if let Ok(circuit) = result {
                pool.report(&request, &circuit, Outcome::Refused);
            }
        }
        sleep(SECOND).await;
        let limit = 8 + start.elapsed().as_secs() as usize / 30;
        // One is shared and one is spare. Another one can be ready if a call gave up last.
        let built = script.builds().len() - 2;
        assert!((limit - 1..=limit + 1).contains(&built), "{is_refused}: {built} circuits, the limit is {limit}");
    }
}

/// A circuit counts exactly once, and only if it was built, also if the stream gives up just as it
/// arrives. The next one gets it.
#[tokio::test(start_paused = true)]
async fn a_stream_gives_up_as_its_circuit_arrives() {
    for patience in [500, 999, 1000, 1001].map(Duration::from_millis) {
        for works in [true, false] {
            let plan = move |_, port: Option<u16>| match port {
                Some(22) => (SECOND, only(port).filter(|_| works)),
                _ => (Duration::ZERO, only(port)),
            };
            let script = Script::new(plan).await;
            let pool = script.pool(1, 64);
            let ssh = request("a.com", 22, "");
            let _ = pool.assign(&ssh, patience).await;
            sleep(SECOND).await;
            if works {
                assert!(pool.assign(&ssh, AT_ONCE).await.is_ok(), "{patience:?}");
                assert_eq!(script.builds_for_ports(), 1, "{patience:?}");
            }
            assert_eq!(use_up(&pool).await, (8 - usize::from(works), 8), "{patience:?}, {works}");
        }
    }
}

// Ports

/// Returns a builder that takes no time. The exits for the web allow port 22 too, and those for
/// another port allow the web.
async fn generous() -> Script {
    Script::new(|_, port| (Duration::ZERO, Some(vec![80, 443, port.unwrap_or(22)]))).await
}

/// Streams go on circuits whose exits allow their port. Those to other ports than the web's share
/// one, but the web never does with them.
#[tokio::test(start_paused = true)]
async fn streams_get_circuits_that_allow_their_port() {
    let script = quick().await;
    let pool = script.pool(2, 64);
    let web = assign(&pool, &request("a.com", 443, "")).await;
    let ssh = assign(&pool, &request("a.com", 22, "")).await;
    assert!(same(&assign(&pool, &request("a.com", 80, "")).await, &web));
    assert!(same(&assign(&pool, &request("a.com", 22, "")).await, &ssh));
    assert!(same(&assign(&pool, &request("b.com", 22, "")).await, &ssh));
    // This has taken no place from the web.
    let other = assign(&pool, &request("b.com", 80, "")).await;
    assert_eq!(count_different([&web, &ssh, &other]), 3);
    // Looking up a name needs no port. Any circuit for the web will do.
    for request in [request("c.com", 443, ""), Request { port: None, ..request("d.com", 0, "") }] {
        let circuit = assign(&pool, &request).await;
        assert!(same(&circuit, &web) || same(&circuit, &other));
    }

    let mut circuits = vec![web, ssh, other];
    for session in ["alice", "bob"] {
        let web = assign(&pool, &request("a.com", 443, session)).await;
        let ssh = assign(&pool, &request("a.com", 22, session)).await;
        assert!(same(&assign(&pool, &request("b.com", 80, session)).await, &web));
        assert!(same(&assign(&pool, &request("b.com", 22, session)).await, &ssh));
        circuits.extend([web, ssh]);
    }
    assert_eq!(count_different(&circuits), circuits.len());
    assert_eq!(script.builds_for_ports(), 3);
}

/// Nothing is built for a port that the exit of a circuit at hand allows, or of one that is being
/// built for the same session or host.
#[tokio::test(start_paused = true)]
async fn circuits_at_hand_are_used_for_other_ports() {
    let script = generous().await;
    let pool = script.pool(2, 64);
    settle().await;
    for isolation in ["", "alice"] {
        let web = pool.assign(&request("a.com", 443, isolation), AT_ONCE).await.unwrap();
        let ssh = pool.assign(&request("a.com", 22, isolation), AT_ONCE).await.unwrap();
        assert!(same(&web, &ssh));
    }
    settle().await;
    pool.assign(&request("a.com", 22, "bob"), AT_ONCE).await.unwrap();
    assert_eq!(script.builds_for_ports(), 0);

    for isolation in ["", "alice"] {
        let script = Script::new(|_, _| (SECOND, Some(vec![80, 443, 22]))).await;
        let pool = Arc::new(script.pool(1, 64));
        let requests = [443, 22].map(|port| request("a.com", port, isolation));
        let circuits: Vec<_> = assign_all(&pool, &requests, MINUTE).await.into_iter().map(Result::unwrap).collect();
        assert!(same(&circuits[0], &circuits[1]), "{isolation}");
        assert_eq!(script.builds_for_ports(), 0, "{isolation}");
    }
}

#[tokio::test(start_paused = true)]
async fn ports_without_an_exit_fail_at_once() {
    let script = quick().await;
    let pool = script.pool(1, 64);
    for isolation in ["", "alice"] {
        let start = Instant::now();
        let err = pool.assign(&request("a.com", NO_EXIT, isolation), MINUTE).await.unwrap_err();
        assert!(err.is::<NoExit>(), "{err}");
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
    settle().await;
    assert_eq!(script.builds().len(), 1);
}

/// A web page can connect to any port, also one that hardly any exit but its own allows. It gets a
/// circuit with such an exit then, but the web never uses that: neither the same host or session,
/// nor others. That does not change when a circuit expires, or if it was at hand already.
#[tokio::test(start_paused = true)]
async fn pages_do_not_choose_the_exit_with_a_port() {
    for (isolation, is_at_hand) in [("", false), ("alice", false), ("alice", true)] {
        let script = Script::new(move |_, port| {
            let odd = port.or(is_at_hand.then_some(6881));
            (Duration::ZERO, Some([80, 443].into_iter().chain(odd).collect()))
        });
        let pool = script.await.pool(1, 64);
        settle().await;
        let odd = request("bank.com", 6881, isolation);
        let web = [("bank.com", isolation), ("b.com", isolation), ("b.com", "bob")];
        let web = web.map(|(host, isolation)| request(host, 443, isolation));
        let (mut chosen, mut for_the_web) = (Vec::new(), Vec::new());
        for i in 0..8 {
            let circuit = assign(&pool, &odd).await;
            if !for_the_web.iter().any(|other| same(other, &circuit)) {
                chosen.push(circuit); // One that the web had before does no harm
            }
            for request in &web {
                let mut request = request.clone();
                for _ in 0..2 {
                    let circuit = assign(&pool, &request).await;
                    assert!(!chosen.iter().any(|other| same(other, &circuit)), "{isolation}, {is_at_hand}, {i}");
                    for_the_web.push(circuit.clone());
                    request.avoid.push(circuit); // as if that one had failed
                }
            }
            sleep(3 * MINUTE).await;
        }
        assert!(!chosen.is_empty());
    }
}

/// A session has one circuit for the web, and one for other ports if they fit on it. Neither takes
/// the place of the other when that has expired.
#[tokio::test(start_paused = true)]
async fn a_session_has_a_circuit_for_the_web_and_one_for_other_ports() {
    let plan =
        |_, port: Option<u16>| (Duration::ZERO, Some(vec![80, 443, port.unwrap_or(80), port.map_or(80, |_| 993)]));
    let pool = Script::new(plan).await.pool(1, 64);
    let get = async |port| {
        let circuit = assign(&pool, &request("a.com", port, "alice")).await;
        (Stream::open(&circuit), circuit)
    };
    let (_first, ssh) = get(22).await;
    sleep(5 * MINUTE).await;
    let (_second, web) = get(443).await;
    assert!(!same(&web, &ssh));
    for _ in 0..2 {
        for (port, circuit) in [(22, &ssh), (993, &ssh), (443, &web), (80, &web)] {
            assert!(same(&get(port).await.1, circuit), "{port}");
        }
    }
    sleep(5 * MINUTE).await;
    let (_third, next_ssh) = get(22).await;
    assert!(same(&get(443).await.1, &web));
    sleep(5 * MINUTE).await;
    let (_fourth, next_web) = get(443).await;
    assert_eq!(count_different([&ssh, &web, &next_ssh, &next_web]), 4);
}

/// The web does not wait for a circuit to another port, which may take long or never come.
#[tokio::test(start_paused = true)]
async fn the_web_does_not_wait_for_other_ports() {
    for isolation in ["", "alice"] {
        let script = Script::new(|_, port| (Duration::ZERO, only(port).filter(|_| port != Some(22)))).await;
        let pool = Arc::new(script.pool(3, 64));
        let ssh = pool.clone();
        let ssh = tokio::spawn(async move { ssh.assign(&request("a.com", 22, isolation), MINUTE).await });
        sleep(10 * SECOND).await; // Until the wait between builds for port 22 is long
        pool.assign(&request("a.com", 443, isolation), AT_ONCE).await.unwrap();
        for request in sessions(10) {
            pool.assign(&request, AT_ONCE).await.unwrap();
        }
        assert!(ssh.await.unwrap().is_err());
    }
}

/// A call gets its circuit as soon as that is there, even if one for another port has waited for
/// longer. A circuit that several could use goes to the one that it was built for.
#[tokio::test(start_paused = true)]
async fn calls_get_the_circuit_for_their_port() {
    // Without isolation, the web gets the circuit that is for the pool. A session gets the next one.
    for (is_isolated, times) in [(false, [(22, 20), (993, 1), (443, 5)]), (true, [(22, 6), (993, 1), (443, 5)])] {
        let script = Script::new(|n, port| match port {
            Some(22) => (20 * SECOND, only(port)),
            Some(_) => (SECOND, only(port)),
            None => (if n < 2 { (5 + n as u32) * SECOND } else { HOUR }, Some(vec![80, 443, 22])),
        });
        let pool = Arc::new(script.await.pool(1, 64));
        let start = Instant::now();
        let calls = times.map(|(port, after)| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let isolation = if is_isolated { port.to_string() } else { String::new() };
                pool.assign(&request(format!("{port}.com"), port, &isolation), MINUTE).await.unwrap();
                assert_eq!(start.elapsed(), after * SECOND, "{port}, {is_isolated}");
            })
        });
        for call in calls {
            call.await.unwrap();
        }
    }
}

/// Calls do not wait for the circuits of others that they could not use.
#[tokio::test(start_paused = true)]
async fn calls_wait_at_the_same_time() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = Arc::new(script.pool(1, 64));
    let mut requests = Vec::new();
    for is_isolated in [true, false] {
        for port in [22, 443, 993] {
            let isolation = if is_isolated { port.to_string() } else { String::new() };
            requests.push(request(format!("{port}.com"), port, &isolation));
        }
    }
    for (request, circuit) in requests.iter().zip(assign_all(&pool, &requests, SECOND * 3 / 2).await) {
        assert!(circuit.is_ok(), "{:?}, {:?}", request.port, request.isolation);
    }
}

/// A call for an unusual port also gets a circuit that was built for the web, if that is there first
/// and its exit allows the port. Its own one is not kept for others then: it could become one of
/// those that all share, although a web page may have chosen the exit.
#[tokio::test(start_paused = true)]
async fn circuits_for_ports_are_not_kept_ready() {
    for (limit, builds) in [(MINUTE, 3), (SECOND / 2, 2)] {
        let plan = |_, port: Option<u16>| (if port.is_some() { 3 * SECOND } else { SECOND }, Some(vec![80, 443, 22]));
        let script = Script::new(plan).await;
        let pool = script.pool(1, 64);
        let start = Instant::now();
        let circuit = pool.assign(&request("a.com", 22, "alice"), limit).await;
        assert_eq!((start.elapsed(), circuit.is_ok()), (limit.min(SECOND), limit > SECOND));
        sleep(10 * SECOND).await;
        // One is ready, and the other one is for that session, whether the call still waits or not.
        assert_eq!((script.builds().len(), script.open().await), (builds, 2));
        assert!(pool.assign(&request("a.com", 22, "alice"), AT_ONCE).await.is_ok());
    }
}

/// A circuit that is being built for a stream that has given up goes to one that waits.
#[tokio::test(start_paused = true)]
async fn waiting_streams_go_before_those_that_gave_up() {
    let script = Script::new(|_, port| (SECOND, only(port))).await;
    let pool = script.pool(1, 64);
    for name in ["alice", "bob"] {
        assert!(pool.assign(&request("a.com", 22, name), SECOND / 4).await.is_err());
    }
    assert!(pool.assign(&request("a.com", 22, "carol"), SECOND).await.is_ok());
    assert_eq!(script.builds_for_ports(), 1);
}

/// Circuits go to the calls in the order in which these came, however long that is ago.
#[tokio::test(start_paused = true)]
async fn calls_are_served_in_turn() {
    // One circuit is for the pool and two are for the calls, but only one arrives in time. The first
    // call has looked for a circuit to share by then.
    let script = Script::new(|n, port| (if n == 0 { SHARE_AFTER + SECOND } else { HOUR }, only(port))).await;
    let pool = script.pool(1, 64);
    let (alice, bob) = (request("a.com", 443, "alice"), request("a.com", 443, "bob"));
    let later = async {
        sleep(SHARE_AFTER / 2).await;
        pool.assign(&bob, ASSIGN_TIMEOUT).await
    };
    let (first, second) = tokio::join!(pool.assign(&alice, ASSIGN_TIMEOUT), later);
    assert!(first.is_ok() && second.is_err());
}

/// Calls for a port whose exits do not answer cannot take up all builds.
#[tokio::test(start_paused = true)]
async fn silent_exits_for_a_port_leave_room_for_others() {
    let plan = |_, port| if port == Some(22) { (MINUTE, None) } else { (Duration::ZERO, only(port)) };
    let script = Script::new(plan).await;
    let pool = Arc::new(script.pool(3, 64));
    let requests = |ports: &[u16], count| {
        let all = ports.iter().cycle().take(count).enumerate();
        all.map(|(i, port)| request("a.com", *port, &format!("{port} {i}"))).collect::<Vec<_>>()
    };
    let (silent, others) = (requests(&[22], 32), requests(&[443, 993], 20));
    let others = async {
        settle().await;
        assign_all(&pool, &others, 5 * SECOND).await
    };
    let (silent, others) = tokio::join!(assign_all(&pool, &silent, MINUTE / 2), others);
    assert!(silent.iter().all(Result::is_err) && others.iter().all(Result::is_ok));
    assert_eq!(script.builds().iter().filter(|build| build.port == Some(22)).count(), 8);
}

/// There is one retry at a time for all ports together, and every port has its turn.
#[tokio::test(start_paused = true)]
async fn failing_ports_are_retried_in_turn() {
    let script = Script::new(|_, _| (Duration::ZERO, None)).await;
    let pool = Arc::new(script.pool(3, 64));
    let requests = [443, 22, 993].map(|port| request("a.com", port, &port.to_string()));
    assert!(assign_all(&pool, &requests, 30 * SECOND).await.iter().all(Result::is_err));
    let mut retries = HashMap::new();
    for build in script.builds().iter().filter(|build| build.start.elapsed() < 30 * SECOND) {
        *retries.entry(build.port).or_insert(0) += 1;
    }
    assert!(retries.len() == 3 && retries.values().all(|count| *count >= 2), "{retries:?}");
    assert!(retries.values().sum::<usize>() <= 10, "{retries:?}");
}

// What exits do not do

/// A destination that an exit has refused gets another circuit. That concerns nobody else, and no
/// other port of that host. Such a circuit does not take the place of the first one either when
/// that has expired: a web page can have one added after the other until it likes the exit.
#[tokio::test(start_paused = true)]
async fn refused_destinations_get_another_circuit() {
    for isolation in ["", "alice"] {
        let pool = generous().await.pool(1, 64);
        settle().await;
        let others = [("a.com", 80), ("b.com", 443), ("b.com", 22)].map(|(host, port)| request(host, port, isolation));
        let first = assign(&pool, &others[0]).await;
        sleep(5 * MINUTE).await;
        let mut circuits = vec![first.clone()];
        for refused in [443, 22].map(|port| request("a.com", port, isolation)) {
            let mut circuit = assign(&pool, &refused).await;
            for _ in 0..3 {
                assert!(same(&assign(&pool, &refused).await, &circuit));
                pool.report(&refused, &circuit, Outcome::Refused);
                pool.report(&refused, &circuit, Outcome::Answered); // of another stream there
                let next = assign(&pool, &refused).await;
                assert!(!same(&next, &circuit));
                circuits.extend([circuit, next.clone()]);
                circuit = next;
            }
            for other in &others {
                assert!(same(&assign(&pool, other).await, &first), "{isolation}: {}:{:?}", other.host, other.port);
            }
        }
        assert_eq!(count_different(&circuits), 1 + 3, "both ports get the same ones");
        sleep(5 * MINUTE).await;
        for other in &others {
            let next = assign(&pool, other).await;
            assert!(!circuits.iter().any(|circuit| same(circuit, &next)), "{isolation}: {:?}", other.port);
        }
    }

    // It shares one that has not refused it, if there is one.
    let script = quick().await;
    let pool = script.pool(2, 64);
    let (a, b) = (request("a.com", 443, ""), request("b.com", 443, ""));
    let (first, second) = (assign(&pool, &a).await, assign(&pool, &b).await);
    pool.report(&a, &first, Outcome::Refused);
    assert!(same(&assign(&pool, &a).await, &second));
    // One that was added for some destination is the last choice for others.
    pool.report(&a, &second, Outcome::Refused);
    let third = assign(&pool, &a).await;
    for i in 0..20 {
        let circuit = assign(&pool, &request(format!("{i}.com"), 443, "")).await;
        assert!(same(&circuit, &first) || same(&circuit, &second));
    }
    let c = request("c.com", 443, "");
    for circuit in [&first, &second] {
        assign(&pool, &c).await;
        pool.report(&c, circuit, Outcome::Refused);
    }
    assert!(same(&assign(&pool, &c).await, &third));
}

/// A stream that failed for another reason is tried on other circuits, which are the same ones each
/// time. The next stream begins with the first one again.
#[tokio::test(start_paused = true)]
async fn avoided_circuits_are_not_blamed() {
    for isolation in ["", "alice"] {
        let script = quick().await;
        let pool = script.pool(1, 64);
        let request = request("a.com", 443, isolation);
        let first = assign(&pool, &request).await;
        for _ in 0..24 {
            let mut retry = request.clone();
            for _ in 0..3 {
                let circuit = assign(&pool, &retry).await;
                assert!(!retry.avoid.iter().any(|other| same(other, &circuit)));
                retry.avoid.push(circuit);
            }
            assert!(same(&retry.avoid[0], &first));
        }
        assert_eq!(script.builds().len(), 3 + 1, "{isolation}");
    }
}

/// Every session can have a stream on three circuits, however many sessions there are.
#[tokio::test(start_paused = true)]
async fn every_session_has_three_tries() {
    let pool = quick().await.pool(1, 64);
    for mut request in sessions(16) {
        for _ in 0..3 {
            let circuit = assign(&pool, &request).await;
            request.avoid.push(circuit);
        }
    }
}

/// An exit that cannot resolve names gets no new streams. But names may not exist, too.
#[tokio::test(start_paused = true)]
async fn exits_that_resolve_no_names_are_given_up() {
    for (names, elsewhere, works, is_given_up) in [
        (3, true, false, true),
        (3, true, true, true), // for some
        (2, true, false, false),
        (3, false, false, true),
        (9, false, true, false),
        (1, false, false, false),
    ] {
        for isolation in ["", "alice"] {
            let pool = quick().await.pool(1, 64);
            use_up(&pool).await; // The budgets are for others
            let good = request("good.com", 443, isolation);
            let circuit = assign(&pool, &good).await;
            for i in 0..names.max(4) {
                let missing = request(format!("missing{}.com", i % names), 443, isolation);
                pool.report(&missing, &circuit, Outcome::Unresolved { elsewhere });
                if works {
                    pool.report(&good, &circuit, Outcome::Opened);
                }
            }
            let now_given_up = !same(&assign(&pool, &good).await, &circuit);
            assert_eq!(now_given_up, is_given_up, "{names} names, {elsewhere}, {works}, {isolation}");
        }
    }
}

/// Names that no exit can resolve do not add up at those that they are tried on after the one in
/// use, which opens other streams. One that is really broken is still noticed.
#[tokio::test(start_paused = true)]
async fn missing_names_blame_nobody() {
    for isolation in ["", "alice"] {
        let script = quick().await;
        let pool = script.pool(3, 64);
        let good = request("good.com", 443, isolation);
        let first = assign(&pool, &good).await;
        let nowhere = Outcome::Unresolved { elsewhere: false };
        let mut circuits = vec![first.clone()];
        for i in 0..15 {
            let mut request = request(format!("missing{i}.com"), 443, isolation);
            pool.report(&request, &first, nowhere);
            request.avoid.push(first.clone());
            for _ in 0..2 {
                let circuit = assign(&pool, &request).await;
                pool.report(&request, &circuit, nowhere);
                circuits.push(circuit.clone());
                request.avoid.push(circuit);
            }
            pool.report(&good, &first, Outcome::Opened);
        }
        assert_eq!(count_different(&circuits), 3, "{isolation}");

        for i in 0..3 {
            let mut request = request(format!("name{i}.com"), 443, isolation);
            request.avoid.push(first.clone());
            let other = assign(&pool, &request).await;
            pool.report(&request, &other, nowhere); // when it was asked before
            pool.report(&request, &first, Outcome::Unresolved { elsewhere: true });
            pool.report(&request, &other, Outcome::Opened);
        }
        assert!(!same(&assign(&pool, &good).await, &first), "{isolation}");
    }
}

/// An exit that has not answered for several hosts gets no new streams, unless it has answered for
/// another one since. A host can be dead itself, and a caller can have waited for only a moment.
#[tokio::test(start_paused = true)]
async fn exits_that_do_not_answer_are_given_up() {
    for (hosts, waited, answered, is_given_up) in [
        (3, 10, None, true),
        (3, 10, Some("before"), true),
        (3, 10, Some("since"), false),
        (3, 10, Some("after most"), false),
        (3, 9, None, false),
        (2, 10, None, false),
        (0, 0, None, false),
    ] {
        let pool = quick().await.pool(1, 64);
        let good = request("good.com", 443, "alice");
        let circuit = assign(&pool, &good).await;
        let answer = |when| {
            if answered == Some(when) {
                pool.report(&good, &circuit, Outcome::Answered);
            }
        };
        answer("before");
        sleep(SECOND).await;
        let since = Instant::now();
        sleep(SECOND).await;
        answer("since");
        sleep(waited * SECOND - SECOND.min(waited * SECOND)).await;
        for i in 0..hosts {
            if i == hosts - 1 {
                answer("after most");
            }
            pool.report(&request(format!("{i}.com"), 443, "alice"), &circuit, Outcome::Unanswered { since });
        }
        let now_given_up = !same(&assign(&pool, &good).await, &circuit);
        assert_eq!(now_given_up, is_given_up, "{hosts} hosts, {waited} s, {answered:?}");
    }
}

/// An exit that has not answered for a host is to blame if another one could open the stream, and
/// it has not answered for others either.
#[tokio::test(start_paused = true)]
async fn an_answer_elsewhere_blames_a_silent_exit() {
    for (waited, opened, answers_others, is_given_up) in
        [(10, true, false, true), (9, true, false, false), (10, false, false, false), (10, true, true, false)]
    {
        let pool = quick().await.pool(1, 64);
        let (mut silent, other) = (request("a.com", 443, "alice"), request("b.com", 443, "alice"));
        let first = assign(&pool, &silent).await;
        let since = Instant::now();
        sleep(waited * SECOND).await;
        if answers_others {
            pool.report(&other, &first, Outcome::Opened);
        }
        pool.report(&silent, &first, Outcome::Unanswered { since });
        silent.avoid.push(first.clone());
        let second = assign(&pool, &silent).await;
        pool.report(&silent, &second, if opened { Outcome::Opened } else { Outcome::Answered });
        let now_given_up = !same(&assign(&pool, &other).await, &first);
        assert_eq!(now_given_up, is_given_up, "{waited} s, {opened}, {answers_others}");
    }
}

/// Only streams to the same host and port move away from an exit that has not answered for them in
/// 10 seconds. They do so even if the application never waits for that long.
#[tokio::test(start_paused = true)]
async fn unanswered_destinations_get_another_circuit() {
    for isolation in ["", "alice"] {
        for (patience, tries) in [(10, 1), (5, 2), (3, 4)] {
            let pool = quick().await.pool(1, 64);
            let (silent, other) = (request("a.com", 81, isolation), request("a.com", 443, isolation));
            let first = assign(&pool, &silent).await;
            assign(&pool, &other).await;
            for i in 0..tries {
                assert!(same(&assign(&pool, &silent).await, &first), "{isolation}, {patience} s: {i}");
                let since = Instant::now();
                sleep(patience * SECOND).await;
                pool.report(&silent, &first, Outcome::Unanswered { since });
            }
            assert!(!same(&assign(&pool, &silent).await, &first), "{isolation}, {patience} s");
            pool.report(&other, &first, Outcome::Answered);
            assert!(!same(&assign(&pool, &silent).await, &first), "{isolation}, {patience} s");
        }
        // Another port of the same host stays, whoever has the server at this one.
        let pool = generous().await.pool(1, 64);
        settle().await;
        let (silent, other) = (request("a.com", 80, isolation), request("a.com", 443, isolation));
        let first = assign(&pool, &other).await;
        assert!(same(&assign(&pool, &silent).await, &first));
        let since = Instant::now();
        sleep(10 * SECOND).await;
        pool.report(&silent, &first, Outcome::Unanswered { since });
        assert!(!same(&assign(&pool, &silent).await, &first));
        assert!(same(&assign(&pool, &other).await, &first));
    }
}

/// A stream that was cancelled after a moment says nothing about the exit. Otherwise a web page
/// could have any host get another circuit.
#[tokio::test(start_paused = true)]
async fn cancelled_streams_move_nobody() {
    for isolation in ["", "alice"] {
        let pool = quick().await.pool(1, 64);
        let good = request("bank.com", 443, isolation);
        let circuit = assign(&pool, &good).await;
        for _ in 0..5 {
            for host in ["bank.com", "b.com", "c.com", "d.com"] {
                let since = Instant::now();
                sleep(2 * SECOND).await;
                pool.report(&request(host, 443, isolation), &circuit, Outcome::Unanswered { since });
            }
        }
        assert!(same(&assign(&pool, &good).await, &circuit), "{isolation}");

        // Longer ones count together, but not beyond an answer.
        for _ in 0..3 {
            let since = Instant::now();
            sleep(5 * SECOND).await;
            pool.report(&good, &circuit, Outcome::Unanswered { since });
            sleep(5 * SECOND).await;
            pool.report(&good, &circuit, Outcome::Answered);
        }
        assert!(same(&assign(&pool, &good).await, &circuit), "{isolation}");
    }
}

/// A circuit is given up at once for what its exit does not do, but no other one with the same
/// isolation in the next 10 minutes. Whoever has a server decides which exits it answers, and
/// could have others use an exit of its choice.
#[tokio::test(start_paused = true)]
async fn circuits_are_not_given_up_at_will() {
    for way in ["names", "no answers", "an answer elsewhere"] {
        let pool = quick().await.pool(1, 64);
        let is_replaced = async |isolation: &str| {
            let good = request("good.com", 443, isolation);
            let mut other_exit = None;
            let circuit = assign(&pool, &good).await;
            let since = Instant::now() - 10 * SECOND;
            let mut bad = request("bad.com", 443, isolation);
            for i in 0..3 {
                let other = request(format!("{i}.com"), 443, isolation);
                match way {
                    "names" => pool.report(&other, &circuit, Outcome::Unresolved { elsewhere: true }),
                    "no answers" => pool.report(&other, &circuit, Outcome::Unanswered { since }),
                    _ => {}
                }
            }
            if way == "an answer elsewhere" {
                assign(&pool, &bad).await;
                pool.report(&bad, &circuit, Outcome::Unanswered { since });
                bad.avoid.push(circuit.clone());
                let other = assign(&pool, &bad).await;
                pool.report(&bad, &other, Outcome::Opened);
                other_exit = Some(other);
            }
            let next = assign(&pool, &good).await;
            assert!(!other_exit.is_some_and(|other| same(&other, &next)), "the page has chosen the next exit");
            !same(&next, &circuit)
        };
        for isolation in ["", "alice", "bob"] {
            assert!(is_replaced(isolation).await, "{way}, {isolation}");
            assert!(!is_replaced(isolation).await, "{way}, {isolation}");
        }
        sleep(10 * MINUTE - SECOND).await;
        assert!(!is_replaced("alice").await, "{way}");
        sleep(SECOND + TIDY_INTERVAL).await;
        assert!(is_replaced("alice").await, "{way}");
    }
}

/// There is an end to it if all hosts are dead, or no name exists. A single dead host always gets a
/// circuit, which does not cost many, and others can still go to another exit.
#[tokio::test(start_paused = true)]
async fn dead_hosts_do_not_have_circuits_built_for_ever() {
    let silent = Outcome::Unanswered { since: Instant::now() - 10 * SECOND };
    let missing = Outcome::Unresolved { elsewhere: false };
    // The limit is for the first circuit, those in its place, and one that is ready.
    for (hosts, outcome, limit) in
        [(1, silent, 3 + 1), (1000, silent, 2 + 1), (1, missing, 1 + 1), (1000, missing, 2 + 1)]
    {
        for isolation in ["", "alice"] {
            let script = quick().await;
            let pool = script.pool(1, 64);
            for i in 0..1000 {
                let request = request(format!("{}.com", i % hosts), 443, isolation);
                let circuit = assign(&pool, &request).await;
                pool.report(&request, &circuit, outcome);
            }
            settle().await;
            assert!(script.builds().len() <= limit, "{hosts} hosts, {isolation}: {}", script.builds().len());
            let refused = request("a.com", 443, isolation);
            pool.report(&refused, &assign(&pool, &refused).await, Outcome::Refused);
            assign(&pool, &refused).await;
        }
    }
}

/// An application that keeps asking for names that do not exist, or for a host that every exit
/// refuses, can use up what there is for trying other exits. That does not take the circuits
/// that others need for their port, also if it has some for the same port itself.
#[tokio::test(start_paused = true)]
async fn endless_failures_leave_ports_alone() {
    for isolation in ["", "browser"] {
        for is_refused in [false, true] {
            let pool = quick().await.pool(1, 64);
            let start = Instant::now();
            for i in 0..80 {
                let host = if is_refused { "refused.com".to_owned() } else { format!("missing{i}.com") };
                let mut request = request(host, 25, isolation);
                for _ in 0..3 {
                    let Ok(circuit) = pool.assign(&request, MINUTE).await else { break };
                    let missing = Outcome::Unresolved { elsewhere: false };
                    pool.report(&request, &circuit, if is_refused { Outcome::Refused } else { missing });
                    request.avoid.push(circuit);
                }
            }
            assert_eq!(start.elapsed(), Duration::ZERO, "{isolation}, {is_refused}");
            for isolation in ["", "mail"] {
                for port in [1000, 1001, 1002, 25, 443] {
                    pool.assign(&request("other.com", port, isolation), AT_ONCE).await.unwrap();
                }
            }
        }
    }
}

// The end

/// A call can be dropped at any time. Others that wait for the same circuit still get it, and
/// otherwise it is there for the next one.
#[tokio::test(start_paused = true)]
async fn calls_can_be_dropped() {
    for (isolation, port) in [("", 443), ("alice", 443), ("", 22), ("alice", 22)] {
        let script = Script::new(|_, port| (SECOND, only(port))).await;
        let pool = script.pool(1, 64);
        let request = request("a.com", port, isolation);
        let start = Instant::now();
        let dropped = timeout(SECOND / 2, pool.assign(&request, MINUTE));
        let (dropped, waiting) = tokio::join!(dropped, pool.assign(&request, MINUTE));
        assert!(dropped.is_err() && waiting.is_ok(), "{isolation}, {port}");
        assert_eq!(start.elapsed(), SECOND, "{isolation}, {port}");

        sleep(5 * SECOND).await;
        assert_eq!(script.builds().len(), 2, "one for both calls, and one that is ready");
        script.end_all();
        let before = script.builds().len();
        assert!(timeout(SECOND / 2, pool.assign(&request, MINUTE)).await.is_err(), "{isolation}, {port}");
        sleep(MINUTE).await;
        assert!(pool.assign(&request, AT_ONCE).await.is_ok(), "{isolation}, {port}");
        let own = 1;
        assert!(script.builds().len() <= before + own + 1, "{isolation}, {port}");
    }
}

/// When the pool is dropped, everything ends: builds, and the circuits, whether they are ready, in
/// use or retired, and whether they have streams.
#[tokio::test(start_paused = true)]
async fn everything_ends_with_the_pool() {
    let script = Script::new(|n, port| (if n < 5 { Duration::ZERO } else { HOUR }, only(port))).await;
    let pool = script.pool(3, 64);
    let mut streams = Vec::new();
    for isolation in ["", "alice"] {
        let request = request("a.com", 443, isolation);
        streams.push(Stream::open(&assign(&pool, &request).await));
        pool.report(&request, &streams.last().unwrap().0, Outcome::Broken);
        streams.push(Stream::open(&assign(&pool, &request).await));
    }
    assert!(pool.assign(&request("a.com", 22, ""), SECOND).await.is_err());
    let builds = script.builds();
    assert_eq!(script.open().await, 5);
    assert_eq!(builds.iter().filter(|build| build.end > Instant::now()).count(), 2, "in progress");

    drop(pool);
    assert!(streams.iter().all(|stream| stream.0.has_ended()));
    assert_eq!(script.open().await, 0);
    assert!(script.is_unused());
}

/// Reports about circuits that the pool does not know, or not any more, change nothing.
#[tokio::test(start_paused = true)]
async fn late_reports_do_no_harm() {
    let (pool, other) = (quick().await.pool(1, 64), quick().await.pool(1, 64));
    let request = request("a.com", 443, "");
    let first = assign(&pool, &request).await;
    pool.report(&request, &first, Outcome::Broken);
    let second = assign(&pool, &request).await;
    for circuit in [&first, &assign(&other, &request).await] {
        for outcome in [Outcome::Opened, Outcome::Refused, Outcome::Broken] {
            pool.report(&request, circuit, outcome);
        }
    }
    assert!(same(&assign(&pool, &request).await, &second));
}

// All at once

/// A circuit that streams were put on.
struct Known {
    circuit: Arc<Circuit>,
    isolation: Option<String>,
    first_used: Instant,
    last_used: Instant,
    /// Whether it ended without the pool.
    broke: bool,
}

struct Chaos {
    script: Script,
    pool: Pool,
    known: Mutex<Vec<Known>>,
}

impl Chaos {
    /// Opens a random stream as the SOCKS server does, on up to three circuits in turn.
    async fn stream(&self, rng: &mut StdRng) {
        let host = ["a.com", "b.com", "c.com", "d.com"][rng.random_range(0..4)];
        let port = [80, 443, 22, 25, NO_EXIT][rng.random_range(0..5)];
        let mut request = request(host, port, ["", "", "one", "two"][rng.random_range(0..4)]);
        for _ in 0..3 {
            let patience = Duration::from_millis([90_000, rng.random_range(0..5000)][rng.random_range(0..2)]);
            let start = Instant::now();
            let result = self.pool.assign(&request, patience).await;
            assert!(start.elapsed() <= patience + AT_ONCE);
            let Ok(circuit) = result else { return };
            self.check(&request, &circuit);
            let outcome = match rng.random_range(0..16) {
                0 | 1 => Some(Outcome::Refused),
                2 => Some(Outcome::Broken),
                3 | 4 => Some(Outcome::Unresolved { elsewhere: rng.random() }),
                5 | 6 => Some(Outcome::Unanswered { since: start }),
                7 => Some(Outcome::Answered),
                8 => None, // It failed for another reason
                9 => return self.break_one(rng),
                _ => {
                    let time = Duration::from_secs(rng.random_range(0..1200) >> rng.random_range(0..10));
                    return self.use_circuit(&request, &circuit, time).await;
                }
            };
            if let Some(outcome) = outcome {
                self.pool.report(&request, &circuit, outcome);
            }
            request.avoid.push(circuit);
        }
    }

    /// Checks that a stream may be put on the circuit.
    fn check(&self, request: &Request, circuit: &Arc<Circuit>) {
        let builds = self.script.builds();
        let build = builds.iter().find(|build| build.circuit.as_ptr() == Arc::as_ptr(circuit)).unwrap();
        let port = request.port.unwrap();
        assert!(build.allows.contains(&port));
        assert!(build.port.is_none() || ![80, 443].contains(&port), "a page may have chosen the exit");
        assert!(!request.avoid.iter().any(|other| same(other, circuit)));
        let mut known = self.known.lock().unwrap();
        let now = Instant::now();
        match known.iter_mut().find(|known| same(&known.circuit, circuit)) {
            Some(known) => {
                assert_eq!(known.isolation, request.isolation);
                assert!(known.first_used.elapsed() < 10 * MINUTE);
                known.last_used = now;
            }
            None => known.push(Known {
                circuit: circuit.clone(),
                isolation: request.isolation.clone(),
                first_used: now,
                last_used: now,
                broke: false,
            }),
        }
    }

    /// Has a stream on the circuit for some time.
    async fn use_circuit(&self, request: &Request, circuit: &Arc<Circuit>, time: Duration) {
        let Ok(stream) = circuit.open_stream() else { return }; // It has just broken
        self.pool.report(request, circuit, Outcome::Opened);
        sleep(time).await;
        let mut known = self.known.lock().unwrap();
        let known = known.iter_mut().find(|known| same(&known.circuit, circuit)).unwrap();
        assert!(known.broke || !circuit.has_ended(), "it was closed with a stream");
        known.last_used = Instant::now();
        circuit.close_stream(stream.id, &[1]);
    }

    /// Ends a random circuit.
    fn break_one(&self, rng: &mut StdRng) {
        let builds = self.script.builds();
        if let Some(circuit) = builds[rng.random_range(0..builds.len())].circuit.upgrade() {
            if let Some(known) = self.known.lock().unwrap().iter_mut().find(|known| same(&known.circuit, &circuit)) {
                known.broke = true;
            }
            circuit.destroy();
        }
    }
}

/// Has many streams come and go for hours, while circuits end and builds fail. Whatever happens, no
/// circuit gets a stream that must not be there, or is closed too early.
#[tokio::test(start_paused = true)]
async fn chaos() {
    for seed in 0..6 {
        let rng = Mutex::new(StdRng::seed_from_u64(seed));
        let script = Script::new(move |_, port| {
            // What was chosen for a port can allow the web, and the other way round.
            let rng = &mut rng.lock().unwrap();
            let mut allows = only(port).unwrap();
            allows.extend([80, 443].into_iter().filter(|_| rng.random()));
            allows.extend(rng.random::<bool>().then_some(22));
            (rng.random_range(0..5) * SECOND, rng.random_ratio(4, 5).then_some(allows))
        });
        let script = script.await;
        // The limit is reached all the time, sometimes, or never. Where it can be, circuits without
        // streams may have to make room for others sooner.
        let (max_extra, grace) = [(2, 5 * SECOND), (12, 5 * SECOND), (1000, MINUTE)][seed as usize % 3];
        let pool = script.pool(3, max_extra);
        let chaos = Arc::new(Chaos { script: script.clone(), pool, known: Mutex::default() });
        let workers = (0..20).map(|worker| {
            let (chaos, mut rng) = (chaos.clone(), StdRng::seed_from_u64(1000 * (seed + 1) + worker));
            tokio::spawn(async move {
                for _ in 0..50 {
                    chaos.stream(&mut rng).await;
                }
            })
        });
        for worker in workers.collect::<Vec<_>>() {
            worker.await.unwrap();
        }

        // What nobody uses any more ends, and new streams still get circuits.
        sleep(12 * MINUTE).await;
        let builds = script.builds();
        let is_ready = |build: &Build| build.port.is_none() && !build.allows.is_empty() && build.closed.is_none();
        assert!(builds.iter().filter(|build| is_ready(build)).count() <= 3, "{seed}");
        for (port, isolation) in [(443, ""), (22, ""), (443, "one"), (22, "two")] {
            assert!(chaos.pool.assign(&request("a.com", port, isolation), ASSIGN_TIMEOUT).await.is_ok());
        }
        for known in chaos.known.lock().unwrap().iter().filter(|known| !known.broke) {
            let build = builds.iter().find(|build| build.circuit.as_ptr() == Arc::as_ptr(&known.circuit)).unwrap();
            let unused = build.closed.unwrap() - known.last_used;
            assert!(unused >= grace, "{seed}: one was closed {unused:?} after its last use");
        }
        drop(chaos);
        assert_eq!(script.open().await, 0);
    }
}
