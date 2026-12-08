use std::path::PathBuf;

use hermes::history::{HistoryStore, ReceiveOutcome, ReceivedEntry, SentEntry, MAX_ENTRIES};

fn sent(label: &str) -> SentEntry {
    SentEntry {
        id: 0,
        share_id: "00112233445566778899aabbccddeeff".into(),
        label: label.into(),
        folder: PathBuf::from("/projects/shot_010"),
        link: "hermesticket://abc".into(),
        created_at_unix: 1_800_000_000,
        expires_at_unix: 1_800_003_600,
        files: 12,
        bytes: 3_000_000,
    }
}

fn received(label: &str, outcome: ReceiveOutcome) -> ReceivedEntry {
    ReceivedEntry {
        id: 0,
        label: label.into(),
        host: "abcdef1234".into(),
        dest: PathBuf::from("/downloads"),
        link: "hermesticket://abc".into(),
        finished_at_unix: 1_800_000_100,
        outcome,
    }
}

#[test]
fn entries_persist_across_reopen_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub").join("history.json");

    let mut h = HistoryStore::open(&path);
    assert!(h.sent().is_empty() && h.received().is_empty());
    let a = h.add_sent(sent("first"));
    let b = h.add_sent(sent("second"));
    assert_ne!(a, b);
    h.add_received(received(
        "shot",
        ReceiveOutcome::Completed { files_downloaded: 3, files_skipped: 9, bytes_downloaded: 42 },
    ));
    h.add_received(received("bad", ReceiveOutcome::Failed { error: "Wrong password".into() }));
    assert!(h.last_error.is_none());

    let h2 = HistoryStore::open(&path);
    assert_eq!(h2.sent().iter().map(|e| e.label.as_str()).collect::<Vec<_>>(), ["second", "first"]);
    assert_eq!(h2.received().len(), 2);
    assert_eq!(h2.received()[0].outcome, ReceiveOutcome::Failed { error: "Wrong password".into() });
}

#[test]
fn deletions_persist_and_ids_stay_unique() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.json");

    let mut h = HistoryStore::open(&path);
    let a = h.add_sent(sent("a"));
    let b = h.add_sent(sent("b"));
    let r = h.add_received(received("r", ReceiveOutcome::Failed { error: "x".into() }));
    h.remove_sent(a);
    h.remove_received(r);

    let mut h = HistoryStore::open(&path);
    assert_eq!(h.sent().len(), 1);
    assert_eq!(h.sent()[0].id, b);
    assert!(h.received().is_empty());
    // Ids are never reused after a reload.
    let c = h.add_sent(sent("c"));
    assert!(c > b && c != a);

    h.clear_sent();
    assert!(HistoryStore::open(&path).sent().is_empty());
}

#[test]
fn history_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = HistoryStore::open(dir.path().join("history.json"));
    for i in 0..MAX_ENTRIES + 5 {
        h.add_sent(sent(&format!("s{i}")));
    }
    assert_eq!(h.sent().len(), MAX_ENTRIES);
    assert_eq!(h.sent()[0].label, format!("s{}", MAX_ENTRIES + 4));
}

#[test]
fn corrupt_file_is_backed_up_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.json");
    std::fs::write(&path, b"{ not json").unwrap();

    let h = HistoryStore::open(&path);
    assert!(h.sent().is_empty());
    assert!(h.last_error.is_some());
    assert!(dir.path().join("history.json.bak").exists());
}

#[test]
fn no_password_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.json");
    let mut h = HistoryStore::open(&path);
    h.add_sent(sent("a"));
    let json = std::fs::read_to_string(&path).unwrap().to_lowercase();
    assert!(!json.contains("password"));
}
