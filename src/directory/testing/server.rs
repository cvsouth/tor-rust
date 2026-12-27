//! A directory server for tests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::sleep;

use crate::circuit::testing::{Event, Relays, build};
use crate::circuit::{Circuit, relay};

/// What a server sends, each piece after some time.
pub(crate) type Answer = Vec<(Duration, Vec<u8>)>;

/// Returns the answer that has this content.
pub(crate) fn ok(content: &[u8]) -> Answer {
    vec![(Duration::ZERO, [b"HTTP/1.0 200 OK\r\n\r\n", content].concat())]
}

/// The requests that a server has got.
pub(crate) type Requests = Arc<Mutex<Vec<String>>>;

/// Returns a circuit with that many hops to a directory server that gives these answers to
/// requests.
pub(crate) async fn directory(
    hops: usize,
    answer: impl FnMut(&str) -> Answer + Send + 'static,
) -> (Arc<Circuit>, Requests) {
    let (setup, relays) = build(hops).await;
    let requests = Requests::default();
    tokio::spawn(serve(relays, answer, requests.clone()));
    (setup.finish(), requests)
}

/// Does what a relay with a directory server does, until the link or the circuit ends.
pub(in crate::directory) async fn serve(
    mut relays: Relays,
    mut answer: impl FnMut(&str) -> Answer,
    requests: Requests,
) {
    let mut partial: HashMap<u16, String> = HashMap::new();
    let mut circuit_window = 1000;
    loop {
        let message = match relays.next().await {
            Event::Message(message) => message,
            _ => return,
        };
        let stream = message.stream;
        match message.command {
            relay::BEGIN_DIR => {
                relays.answer(relay::CONNECTED, stream, b"");
                partial.insert(stream, String::new());
                continue;
            }
            relay::DATA => {}
            relay::SENDME if stream == 0 => {
                circuit_window += 100;
                continue;
            }
            _ => continue,
        }
        let request = partial.get_mut(&stream).unwrap();
        request.push_str(str::from_utf8(&message.data).unwrap());
        if !request.ends_with("\r\n\r\n") {
            continue;
        }
        let request = partial.remove(&stream).unwrap();
        requests.lock().unwrap().push(request.clone());

        let mut stream_window = 500;
        for (delay, piece) in answer(&request) {
            sleep(delay).await;
            for data in piece.chunks(crate::circuit::MAX_DATA_LEN) {
                while stream_window == 0 || circuit_window == 0 {
                    match relays.next().await {
                        Event::Message(message) if message.command != relay::SENDME => {}
                        Event::Message(message) if message.stream == 0 => circuit_window += 100,
                        Event::Message(_) => stream_window += 50,
                        _ => return,
                    }
                }
                relays.answer(relay::DATA, stream, data);
                stream_window -= 1;
                circuit_window -= 1;
            }
        }
        relays.answer(relay::END, stream, &[6]);
    }
}
