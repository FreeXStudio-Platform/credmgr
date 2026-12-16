//! The broker's framing answers over a real listener and a real client (doc 28 §2.2, §14; X03 PR-1 moved the line
//! read to `credmgr-ipc` and kept these answers in `server.rs`). They describe the behaviour before the move.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use credmgr_brokerd::server;
use credmgr_ipc::{Endpoint, RUN_DIR, SOCKET_NAME};
use serde_json::Value;

/// A broker over an empty vault folder, served by `server::bind_and_run` on `<vault>/run/broker.sock`.
fn serving_broker() -> (common::Fixture, std::path::PathBuf) {
    let f = common::empty_broker();
    let vault_dir = f.state.paths.root().to_path_buf();
    std::fs::create_dir_all(vault_dir.join(RUN_DIR)).unwrap();
    let endpoint = Endpoint::for_vault_dir(&vault_dir).unwrap();
    let state = Arc::clone(&f.state);
    std::thread::spawn(move || {
        let _ = server::bind_and_run(state, &endpoint);
    });
    let socket = vault_dir.join(RUN_DIR).join(SOCKET_NAME);
    for _ in 0..250 {
        if UnixStream::connect(&socket).is_ok() {
            return (f, socket);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("the broker never opened its socket");
}

fn reply(reader: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.ends_with('\n'), "one line per reply: {line:?}");
    serde_json::from_str(&line).unwrap()
}

#[test]
fn non_utf8_and_non_json_answer_with_question_mark_and_keep_the_connection() {
    let (_f, socket) = serving_broker();
    let mut client = UnixStream::connect(&socket).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());

    client.write_all(b"\xff\xfe\n").unwrap();
    let r = reply(&mut reader);
    assert_eq!(r["id"], "?");
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"], "malformed_request", "{r}");

    client.write_all(b"not json\n").unwrap();
    let r = reply(&mut reader);
    assert_eq!(r["id"], "?");
    assert_eq!(r["error"], "malformed_request", "{r}");

    // An empty line is skipped without an answer; the connection still serves the next request.
    client
        .write_all(b"\n{\"id\":\"7\",\"op\":\"vault.status\"}\n")
        .unwrap();
    let r = reply(&mut reader);
    assert_eq!(r["id"], "7", "{r}");
    assert_eq!(r["ok"], true, "{r}");
}

#[test]
fn an_over_long_line_answers_once_and_closes() {
    let (_f, socket) = serving_broker();
    let client = UnixStream::connect(&socket).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(120)))
        .unwrap();
    let writer = client.try_clone().unwrap();
    // One byte more than the cap, with no newline: the broker stops reading there.
    let sender = std::thread::spawn(move || {
        let mut writer = writer;
        let chunk = vec![b'x'; 1024 * 1024];
        let mut left = credmgr_ipc::REQUEST_LINE_MAX + 1;
        while left > 0 {
            let n = left.min(chunk.len());
            writer.write_all(&chunk[..n]).unwrap();
            left -= n;
        }
    });
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let r = reply(&mut reader);
    sender.join().unwrap();
    assert_eq!(r["id"], "?");
    assert_eq!(r["error"], "malformed_request", "{r}");
    assert!(
        r["message"]
            .as_str()
            .is_some_and(|m| m.contains("at most 128 MiB")),
        "{r}"
    );
    let mut rest = Vec::new();
    assert_eq!(
        reader.read_to_end(&mut rest).unwrap(),
        0,
        "the connection is closed after the one answer"
    );
}
