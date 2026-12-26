//! Has exit relays do what applications ask for. If one is not up to it, another one is tried.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, timeout};

use super::request::Reply;
use crate::circpool::{ASSIGN_TIMEOUT, NoExit, Outcome, Pool, Request};
use crate::circuit::{Circuit, NoAnswer};
use crate::error::{Error, Result};
use crate::stream::EndError;

/// How many circuits a request is tried on if the attempts fail. Those that get no answer do not
/// count. As in C Tor, only time limits them, but after this many circuits they begin again with
/// the first.
const MAX_ATTEMPTS: usize = 3;
/// How long a request can take in all. C Tor gives up after two minutes (`SocksTimeout`).
const WINDOW: Duration = Duration::from_secs(115);
/// How long to wait for another circuit if an exit has already said that it cannot do it. The next
/// one may say the same.
const OTHER_EXIT_WAIT: Duration = Duration::from_secs(30);

/// Keeps lookups for the DNS server off the circuits of connections, as in C Tor. No connection has
/// this token.
pub(super) const DNS_ISOLATION: &str = "dns";

/// Why a request failed, and what to tell the application.
#[derive(Debug)]
pub(super) struct Failed {
    pub(super) reply: Reply,
    pub(super) err: Error,
}

impl Failed {
    /// Chooses the reply as C Tor does for each reason that a relay can give.
    pub(super) fn new(err: Error) -> Failed {
        let reply = match err.find::<EndError>().map(|end| end.reason) {
            None | Some(EndError::RESOLVE_FAILED | EndError::NO_ROUTE) => Reply::HostUnreachable,
            Some(EndError::CONNECT_REFUSED | EndError::DONE | EndError::CONN_RESET) => Reply::Refused,
            Some(EndError::EXIT_POLICY) => Reply::NotAllowed,
            Some(EndError::TIMEOUT) => Reply::Expired,
            Some(_) => Reply::Failure,
        };
        Failed { reply, err }
    }
}

/// Calls `ask` with a circuit for the request and how long to wait for the exit's answer. If the
/// circuit turns out not to be up to it, this tries others.
///
/// This can be dropped at any time. The pool hears what became of each attempt.
pub(super) async fn ask<T, F: Future<Output = Result<T>>>(
    pool: &Pool,
    mut request: Request,
    ask: impl Fn(Arc<Circuit>, Duration) -> F,
) -> Result<T, Failed> {
    let start = Instant::now();
    let ipv6_port = request.port.filter(|_| request.host.starts_with('['));
    let is_dns = request.isolation.as_deref() == Some(DNS_ISOLATION);
    let mut unresolved = Unresolved { pool, request: request.clone(), circuits: Vec::new(), elsewhere: false };
    let mut unanswered = 0; // Attempts that got no answer
    let (mut silent, mut failed) = (Vec::new(), Vec::new()); // Their circuits, and those of other attempts
    let mut last: Option<Error> = None;

    // The exit is no good for the destination. For names to look up, the pool does not hear of it:
    // they are tried on the same three circuits again. Otherwise a web page could have more and
    // more added, with names that every exit fails to find at first.
    let refused = |request: &Request, circuit: &Arc<Circuit>| {
        if !is_dns {
            pool.report(request, circuit, Outcome::Refused);
        }
    };

    while failed.len() < MAX_ATTEMPTS {
        // These are the times of C Tor (compute_retry_timeout). An exit that has not answered by
        // then is often one that will not.
        let answer_time = Duration::from_secs(if unanswered < 2 { 10 } else { 15 });
        let mut wait = WINDOW.saturating_sub(start.elapsed() + answer_time).min(ASSIGN_TIMEOUT);
        if last.as_ref().is_some_and(|err| err.is::<EndError>()) {
            wait = wait.min(OTHER_EXIT_WAIT);
        }
        if wait.is_zero() {
            break;
        }
        request.avoid = [&failed[..], &silent].concat();
        let circuit = match pool.assign(&request, wait).await {
            Ok(circuit) if request.avoid.iter().any(|avoid| Arc::ptr_eq(avoid, &circuit)) => break,
            Ok(circuit) => circuit,
            Err(err) if err.is::<NoExit>() => return Err(Failed { reply: Reply::NotAllowed, err }),
            Err(err) => match last {
                None => return Err(Failed { reply: Reply::Failure, err: err.context("get circuit") }),
                Some(last) => return Err(Failed::new(last.context(format!("no other circuit to try ({err})")))),
            },
        };

        let result = if ipv6_port.is_some_and(|port| !circuit.exit_allows_ipv6(port)) {
            // The pool chooses exits by their policy for IPv4. C Tor never asks one that does not
            // allow IPv6 for an IPv6 address.
            Err(EndError { reason: EndError::EXIT_POLICY }.into())
        } else {
            let outcome = Outcome::Unanswered { since: Instant::now() };
            let mut attempt = Attempt { pool, request: &request, circuit: &circuit, outcome };
            let result = timeout(answer_time, ask(circuit.clone(), answer_time)).await;
            let result = result.unwrap_or_else(|_| Err(Error::new(NoAnswer)));
            attempt.outcome = match &result {
                Ok(_) => Outcome::Opened,
                Err(err) if err.is::<NoAnswer>() => outcome,
                Err(err) if err.is::<EndError>() => Outcome::Answered,
                // Not even a refusal came back, so the circuit itself may be broken. Like C Tor, put
                // no more streams on it.
                Err(_) => Outcome::Broken,
            };
            result
        };
        let err = match result {
            Ok(done) => {
                // So it was not the destination's fault that the others failed.
                unresolved.elsewhere = true;
                failed.iter().for_each(|circuit| refused(&request, circuit));
                return Ok(done);
            }
            Err(err) => err,
        };
        let err = last.insert(err);
        if err.is::<NoAnswer>() {
            unanswered += 1;
            silent.push(circuit);
            if silent.len() == MAX_ATTEMPTS {
                silent.clear();
            }
            continue;
        }
        // C Tor tries again for the same reasons, except for a timeout.
        match err.find::<EndError>().map(|end| end.reason) {
            None => {}
            Some(EndError::EXIT_POLICY | EndError::HIBERNATING | EndError::RESOURCE_LIMIT) => {
                refused(&request, &circuit)
            }
            // These can be the exit's fault or the destination's: a name that does not exist looks
            // like a resolver that does not work. The exit is only to blame if another one can do
            // it.
            Some(EndError::RESOLVE_FAILED) => unresolved.circuits.push(circuit.clone()),
            Some(EndError::MISC | EndError::TIMEOUT | EndError::NO_ROUTE) => {}
            // The destination's own answer
            Some(reason) => {
                unresolved.elsewhere |= reason == EndError::CONNECT_REFUSED; // The exit has found it
                break;
            }
        }
        failed.push(circuit);
    }
    Err(Failed::new(last.unwrap_or_else(|| Error::msg("there was no time for an attempt"))))
}

/// Tells the pool in the end what became of an attempt.
struct Attempt<'a> {
    pool: &'a Pool,
    request: &'a Request,
    circuit: &'a Arc<Circuit>,
    outcome: Outcome,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.pool.report(self.request, self.circuit, self.outcome);
    }
}

/// Tells the pool in the end that the exits of some circuits could not resolve the name.
struct Unresolved<'a> {
    pool: &'a Pool,
    request: Request,
    circuits: Vec<Arc<Circuit>>,
    /// Whether another exit could.
    elsewhere: bool,
}

impl Drop for Unresolved<'_> {
    fn drop(&mut self) {
        let mut elsewhere = self.elsewhere;
        if self.request.isolation.as_deref() == Some(DNS_ISOLATION) {
            if !elsewhere {
                return; // Programs look up many names that do not work anywhere
            }
            elsewhere = false; // So that the pool does not keep the name off the circuit
        }
        for circuit in &self.circuits {
            self.pool.report(&self.request, circuit, Outcome::Unresolved { elsewhere });
        }
    }
}
