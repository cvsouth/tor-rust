//! What a stream does at its end, and what becomes of its circuit.

use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Waker};

use tokio::io::AsyncWrite;

use super::*;
use crate::stream::EndError;

/// Services that run Arti end a stream with reason MISC after a normal end of the data. Any other reason than that and
/// DONE is an error, but all that came before it can be read.
#[tokio::test(start_paused = true)]
async fn end_of_data() {
    for (reason, is_complete) in
        [(Some(EndError::DONE), true), (Some(EndError::MISC), true), (Some(EndError::CONN_RESET), false), (None, false)]
    {
        let test = Test::new(1).await;
        test.network.react(move |ask, n| match ask {
            Ask::Data if n == 1 => {
                let data = std::iter::repeat_n(now(relay::DATA, &[7; 100]), 120);
                Reaction::Only(data.chain(reason.map(|reason| now(relay::END, &[reason]))).collect())
            }
            Ask::Data => SILENCE,
            _ => USUAL,
        });
        let mut stream = test.connect("").await.unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.flush().await.unwrap();
        if reason.is_none() {
            test.network.open().await;
            test.network.destroy_circuits().await;
        }
        // An application can go on sending until the end.
        let err = loop {
            if let Err(err) = stream.write_all(b"more").await {
                break err;
            }
        };
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);

        let mut data = Vec::new();
        for _ in 0..2 {
            let result = stream.read_to_end(&mut data).await;
            assert_eq!(result.is_ok(), is_complete, "reason {reason:?}: {result:?}");
            assert!(result.is_ok() || result.is_err_and(|err| err.kind() == ErrorKind::UnexpectedEof));
            assert_eq!(data, [7; 12_000]);
        }
        drop(stream);
        test.end().await;
    }
}

/// To flush or shut down a stream takes until the link has what was written.
#[tokio::test(start_paused = true)]
async fn flush_and_shutdown() {
    let test = Test::new(1).await;
    let mut stream = test.connect("").await.unwrap();
    for finish in [AsyncWrite::poll_flush, AsyncWrite::poll_shutdown] {
        stream.write_all(b"data").await.unwrap();
        // The task of the link has had no chance to take it yet.
        assert!(finish(Pin::new(&mut stream), &mut Context::from_waker(Waker::noop())).is_pending());
        std::future::poll_fn(|cx| finish(Pin::new(&mut stream), cx)).await.unwrap();
    }
    drop(stream);
    test.end().await;
}

/// Relays drop what is still queued on a circuit when that is closed. So one that takes no more streams stays open if
/// the service may not have got all data of any of its streams yet, and ends at once otherwise.
#[tokio::test(start_paused = true)]
async fn lingering() {
    let test = Test::new(3).await;
    test.network.react(|ask, _| match ask {
        Ask::Data => Reaction::Only(vec![now(relay::END, &[EndError::DONE])]),
        _ => USUAL,
    });
    // Has the service end the stream.
    let end = async |mut stream: Stream| {
        stream.write_all(b"bye").await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    };
    for (close_first, ends) in [(true, true), (false, true), (false, false)] {
        let (mut first, mut second) = (test.connect("").await.unwrap(), test.connect("").await.unwrap());
        for stream in [&mut first, &mut second] {
            assert_eq!(stream.read(&mut []).await.unwrap(), 0); // This is not the end
        }
        test.network.supersede();
        drop(test.connect("").await.unwrap()); // The next two streams are on this circuit
        if close_first {
            drop(first);
            end(second).await;
        } else {
            end(first).await;
            assert_eq!(test.network.open().await, 2, "the second stream is still open");
            if ends {
                end(second).await;
            } else {
                drop(second);
            }
        }
        let lingers = close_first || !ends;
        assert_eq!(test.network.open().await, 1 + usize::from(lingers));
        sleep(2 * MINUTE).await;
        assert_eq!(test.network.open().await, 1);
    }

    // There is nothing to wait for if the circuit ends.
    drop(test.connect("").await.unwrap());
    let Test { network, client, tasks: before } = test;
    drop(client);
    assert_eq!((network.open().await, tasks()), (1, before + 2));
    network.destroy_circuits().await;
    assert_eq!((network.open().await, tasks()), (0, before));
}
