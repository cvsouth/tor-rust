//! What the client says about the services that it visits.

use std::fmt::{Debug, Write as _};
use std::sync::Mutex;

use data_encoding::{BASE32_NOPAD, BASE64_NOPAD, HEXLOWER};
use tracing::field::Field;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use super::*;
use crate::internal::testing::listen;

/// Collects what is logged, with a line for each event.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Line>>>);

struct Line {
    level: Level,
    /// The module that has logged it.
    target: &'static str,
    text: String,
}

impl Subscriber for Log {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
    }

    fn event(&self, event: &Event<'_>) {
        let mut text = String::new();
        event.record(&mut |field: &Field, value: &dyn Debug| write!(text, "{field}={value:?} ").unwrap());
        let metadata = event.metadata();
        self.0.lock().unwrap().push(Line { level: *metadata.level(), target: metadata.target(), text });
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Neither the log nor an error or a stream, which callers log, says which service was visited, or has a key of the
/// user. That rules out the relays of the service too: only one service, or a few, use an introduction point.
#[tokio::test(start_paused = true)]
async fn nothing_names_the_service() {
    let log = Log::default();
    let _guard = listen(log.clone());

    let test = Test::new(3).await;
    let token = "hunter2";
    test.visit(token).await;
    let stream = format!("{:?}", test.connect(token).await.unwrap());
    assert!(stream.starts_with("Stream("), "{stream}");
    test.network.destroy_circuits().await;
    test.visit(token).await;
    let loudest = log.0.lock().unwrap().iter().map(|line| line.level).min().unwrap();
    assert_eq!(loudest, Level::DEBUG, "normal visits are not to be seen");

    let mut errors = Vec::new();
    let mut fail = async |asked, reaction: fn() -> Reaction| {
        test.network.destroy_circuits().await;
        test.network.react(move |ask, _| if ask == asked { reaction() } else { USUAL });
        let is_known = asked != Ask::Descriptor && asked != Ask::Data;
        errors.push(test.fail(if is_known { token } else { "hunter2 again" }).await.0);
    };
    fail(Ask::Rendezvous, || Reaction::Destroy).await;
    fail(Ask::Introduction, || Reaction::Only(vec![now(relay::INTRODUCE_ACK, &[0, 1, 0])])).await;
    fail(Ask::Visit, || SILENCE).await;
    fail(Ask::Stream, || Reaction::Destroy).await;
    fail(Ask::Descriptor, || Reaction::Only(not_found())).await;
    fail(Ask::Descriptor, || SILENCE).await;
    fail(Ask::Descriptor, || Reaction::Destroy).await;
    fail(Ask::Descriptor, || Reaction::Only(vec![now(relay::END, &[1])])).await;
    fail(Ask::Descriptor, || Reaction::Only(serve("hs-descriptor 3\n"))).await;
    fail(Ask::Descriptor, || Reaction::Only(serve(&"x".repeat(60_000)))).await;
    let client_key = StaticSecret::random();
    test.network.state().service.clients = vec![PublicKey::from(&StaticSecret::random())];
    fail(Ask::Data, || USUAL).await;
    test.network.state().client_key = Some(client_key.clone());
    fail(Ask::Data, || USUAL).await;
    test.network.builds(|_| (MINUTE, Ok(())));
    fail(Ask::Data, || USUAL).await;
    test.network.builds(|_| offline());
    fail(Ask::Data, || USUAL).await;

    let (mut service, mut relays) = (vec![token.to_string()], Vec::new());
    {
        let state = test.network.state();
        let forms = |secret: &[u8]| {
            [HEXLOWER, BASE64_NOPAD, BASE32_NOPAD]
                .map(|base| base.encode(secret))
                .into_iter()
                .chain([format!("{secret:?}")])
        };
        let keys = state.service.service(&state.consensus);
        service.push(state.service.address().trim_end_matches(".onion").to_string());
        service.extend(forms(&decode_address(&state.service.address()).unwrap()));
        service.extend(forms(&keys.blinded_key));
        service.extend(forms(client_key.as_bytes()).chain(forms(PublicKey::from(&client_key).as_bytes())));
        let points = state.service.intro_points.iter().map(|point| point.relay.clone());
        for relay in points.chain(keys.hs_dirs(&state.consensus).unwrap()).chain([test.network.rendezvous_point()]) {
            relays.push(relay.addr.ip().to_string());
            relays.extend(relay.ipv6.map(|addr| addr.ip().to_string()));
            relays.extend(forms(&relay.rsa_id));
            relays.extend(relay.ed25519_id.iter().flat_map(|id| forms(id)));
        }
    }
    let names = |text: &str, secrets: &[String]| {
        let text = text.to_lowercase();
        secrets.iter().any(|secret| text.contains(&secret.to_lowercase()))
    };
    for text in errors.iter().map(|err| format!("{err} {err:?}")).chain([stream]) {
        assert!(!names(&text, &service) && !names(&text, &relays), "{text}");
    }
    let lines = std::mem::take(&mut *log.0.lock().unwrap());
    for Line { level, target, text } in &lines {
        assert!(!names(text, &service), "{target}: {text}");
        // The debug log of what builds circuits can name relays.
        let is_own = target.starts_with("tor_rust::onion");
        assert!(!names(text, &relays) || *level > Level::INFO && !is_own, "{target}: {text}");
    }
    assert!(lines.iter().any(|line| line.text.contains("fetching the descriptor again")), "not all steps were logged");
    test.end().await;
}
