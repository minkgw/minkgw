//! The idle timeout of an upgraded connection on the paused clock, with the
//! scripted ends of the L4 idle tests.

use std::time::Duration;

use super::copy_upgraded;
use crate::l4_proxy::idle_tests::{Clock, Peer, Session, assert_times_out_after};

const IDLE: Duration = Duration::from_secs(10);
const MS: Duration = Duration::from_millis(1);

async fn start(client: &Peer, backend: &Peer, idle: Option<Duration>) -> (Session, Clock) {
    let clock = Clock::start();
    let (mut down, mut up) = (client.proxy_end(), backend.proxy_end());
    let session = tokio::spawn(async move { copy_upgraded(&mut down, &mut up, idle).await });
    clock.settle().await;
    (session, clock)
}

#[tokio::test(start_paused = true)]
async fn a_silent_session_closes_both_ends() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, mut clock) = start(&client, &backend, Some(IDLE)).await;
    assert_times_out_after(session, &mut clock, IDLE).await;
    assert!(client.is_released() && backend.is_released());
}

#[tokio::test(start_paused = true)]
async fn bytes_in_either_direction_restart_the_timeout() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, mut clock) = start(&client, &backend, Some(IDLE)).await;
    for (from, to) in [(&client, &backend), (&backend, &client)].repeat(2) {
        clock.advance(IDLE - MS).await;
        from.send(b"ping");
        clock.settle().await;
        assert!(to.received().ends_with("ping"));
    }
    assert_eq!(client.received(), "pingping");
    assert_eq!(backend.received(), "pingping");
    assert_times_out_after(session, &mut clock, IDLE).await;
}

/// A peer that stopped reading: only bytes that it accepts count.
#[tokio::test(start_paused = true)]
async fn a_blocked_write_times_out_and_a_partial_one_restarts_the_timeout() {
    let (client, backend) = (Peer::open(), Peer::open());
    backend.accept(0);
    let (session, mut clock) = start(&client, &backend, Some(IDLE)).await;
    client.send(b"ping");
    // The read counts from here, so later only the write moves the deadline.
    clock.settle().await;
    clock.advance(IDLE - MS).await;
    backend.accept(2);
    clock.settle().await;
    assert_eq!(backend.received(), "pi");
    assert_times_out_after(session, &mut clock, IDLE).await;
    assert_eq!(backend.received(), "pi");
}

#[tokio::test(start_paused = true)]
async fn a_half_closed_session_times_out_too() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, mut clock) = start(&client, &backend, Some(IDLE)).await;
    client.close();
    clock.advance(IDLE - MS).await;
    assert!(backend.wire().shut, "the end of the client is passed on");
    backend.send(b"rest");
    clock.settle().await;
    assert_eq!(client.received(), "rest");
    assert_times_out_after(session, &mut clock, IDLE).await;
}

#[tokio::test(start_paused = true)]
async fn a_closed_session_ends_with_its_byte_counts() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, clock) = start(&client, &backend, Some(IDLE)).await;
    client.send(b"ping");
    backend.send(b"answer");
    client.close();
    backend.close();
    clock.settle().await;
    assert!(session.is_finished());
    assert_eq!(session.await.unwrap().unwrap(), (4, 6));
}

#[tokio::test(start_paused = true)]
async fn without_a_timeout_a_silent_session_stays_open() {
    let (client, backend) = (Peer::open(), Peer::open());
    let (session, mut clock) = start(&client, &backend, None).await;
    clock.advance(Duration::from_secs(30 * 86_400)).await;
    assert!(!session.is_finished());
    client.send(b"ping");
    clock.settle().await;
    assert_eq!(backend.received(), "ping");
}
