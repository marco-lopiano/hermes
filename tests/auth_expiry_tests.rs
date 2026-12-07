use std::path::PathBuf;
use std::time::Duration;

use hermes::auth::{
    generate_password, host_pake_respond, new_share_id, ReceiverPake, ShareSession, ShareTicket,
    TICKET_PREFIX,
};
use hermes::config::MAX_FAILED_ATTEMPTS;
use hermes::manifest::ProjectManifest;
use hermes::AppError;
use iroh::{EndpointAddr, SecretKey};

const NOW: u64 = 1_800_000_000;

fn session(password: &str, ttl_secs: u64) -> ShareSession {
    ShareSession::new(
        new_share_id(),
        password,
        NOW,
        Duration::from_secs(ttl_secs),
        ProjectManifest::default(),
        PathBuf::from("/tmp/project"),
    )
}

fn ticket(expires: u64) -> ShareTicket {
    let host = SecretKey::generate().public();
    ShareTicket::new(new_share_id(), EndpointAddr::new(host), expires, "shot_010")
}

#[test]
fn ticket_roundtrip_and_no_password_inside() {
    let password = "SECRET-PASS-WORD-9999";
    let t = ticket(NOW + 3600);
    let s = t.encode();
    assert!(s.starts_with(TICKET_PREFIX));
    assert!(!s.contains(password));
    let back = ShareTicket::decode(&format!("  {s}\n")).unwrap();
    assert_eq!(back, t);
    // The decoded payload carries no password field at all.
    let debug = format!("{back:?}");
    assert!(!debug.to_lowercase().contains("password"));
}

#[test]
fn invalid_tickets_are_rejected() {
    for bad in [
        "",
        "hello",
        "https://example.com",
        "hermesticket://",
        "hermesticket://!!!not-base64!!!",
        "hermesticket://AAAA",
    ] {
        assert!(
            matches!(ShareTicket::decode(bad), Err(AppError::InvalidTicket(_))),
            "{bad:?} should be invalid"
        );
    }
    // Truncated real ticket.
    let s = ticket(NOW + 10).encode();
    let truncated = &s[..s.len() - 10];
    assert!(matches!(ShareTicket::decode(truncated), Err(AppError::InvalidTicket(_))));
}

#[test]
fn ticket_expiry_is_checked_locally() {
    let t = ticket(NOW + 60);
    assert!(t.check_not_expired(NOW).is_ok());
    assert!(t.check_not_expired(NOW + 59).is_ok());
    assert!(matches!(t.check_not_expired(NOW + 60), Err(AppError::Expired)));
    assert!(matches!(t.check_not_expired(NOW + 10_000), Err(AppError::Expired)));
}

#[test]
fn session_expiry() {
    let mut s = session("pw", 3600);
    assert_eq!(s.expires_at_unix, NOW + 3600);
    assert!(s.check_access(NOW + 3599).is_ok());
    assert!(matches!(s.check_access(NOW + 3600), Err(AppError::Expired)));
    assert!(matches!(s.try_password("pw", NOW + 4000), Err(AppError::Expired)));
    // Expired attempts don't consume the attempt budget.
    assert_eq!(s.failed_attempts(), 0);
}

#[test]
fn session_revocation() {
    let mut s = session("pw", 3600);
    assert!(s.try_password("pw", NOW).is_ok());
    s.revoke();
    assert!(s.is_revoked());
    assert!(matches!(s.check_access(NOW), Err(AppError::Revoked)));
    assert!(matches!(s.try_password("pw", NOW), Err(AppError::Revoked)));
}

#[test]
fn lockout_after_max_failed_attempts() {
    let mut s = session("right", 3600);
    for i in 1..MAX_FAILED_ATTEMPTS {
        match s.try_password("wrong", NOW) {
            Err(AppError::WrongPassword { remaining }) => assert_eq!(remaining, MAX_FAILED_ATTEMPTS - i),
            other => panic!("attempt {i}: {other:?}"),
        }
    }
    // Correct password still works before the limit and doesn't consume budget.
    assert!(s.try_password("right", NOW).is_ok());
    assert_eq!(s.failed_attempts(), MAX_FAILED_ATTEMPTS - 1);
    // Final failure locks the share.
    assert!(matches!(s.try_password("wrong", NOW), Err(AppError::LockedOut)));
    assert!(s.is_locked());
    // Even the correct password is refused now.
    assert!(matches!(s.try_password("right", NOW), Err(AppError::LockedOut)));
    assert!(matches!(s.check_access(NOW), Err(AppError::LockedOut)));
}

#[test]
fn aborted_attempts_count_against_the_limit() {
    let mut s = session("pw", 3600);
    for _ in 0..MAX_FAILED_ATTEMPTS {
        s.begin_attempt(NOW).unwrap(); // never completed
    }
    assert!(matches!(s.begin_attempt(NOW), Err(AppError::LockedOut)));
}

#[test]
fn password_whitespace_is_ignored() {
    let mut s = session("  ABCD-EFGH  ", 60);
    assert!(s.try_password("ABCD-EFGH\n", NOW).is_ok());
}

#[test]
fn generated_passwords_look_right() {
    let a = generate_password();
    let b = generate_password();
    assert_ne!(a, b);
    assert_eq!(a.len(), 19);
    assert_eq!(a.split('-').count(), 4);
    assert!(a.chars().all(|c| c == '-' || c.is_ascii_uppercase() || c.is_ascii_digit()));
}

#[test]
fn spake2_handshake_right_and_wrong_password() {
    let share = new_share_id();
    let recv = SecretKey::generate().public();
    let host = SecretKey::generate().public();

    // Correct password: both confirmations verify.
    let (pake, msg_a) = ReceiverPake::start("Hunter-2", share, &recv, &host);
    let (msg_b, host_key) = host_pake_respond("Hunter-2", share, &recv, &host, &msg_a).unwrap();
    let recv_key = pake.finish(&msg_b).unwrap();
    assert!(host_key.verify_receiver(&recv_key.receiver_confirmation()));
    assert!(recv_key.verify_host(&host_key.host_confirmation()));
    // Tags are role-separated.
    assert!(!host_key.verify_receiver(&recv_key.host_confirmation()));

    // Wrong password: host rejects the receiver's confirmation.
    let (pake, msg_a) = ReceiverPake::start("wrong", share, &recv, &host);
    let (msg_b, host_key) = host_pake_respond("Hunter-2", share, &recv, &host, &msg_a).unwrap();
    let recv_key = pake.finish(&msg_b).unwrap();
    assert!(!host_key.verify_receiver(&recv_key.receiver_confirmation()));

    // Bound to the peer ids: same password, different receiver id ⇒ mismatch.
    let other = SecretKey::generate().public();
    let (pake, msg_a) = ReceiverPake::start("Hunter-2", share, &other, &host);
    let (msg_b, host_key) = host_pake_respond("Hunter-2", share, &recv, &host, &msg_a).unwrap();
    let recv_key = pake.finish(&msg_b).unwrap();
    assert!(!host_key.verify_receiver(&recv_key.receiver_confirmation()));

    // Bound to the share id.
    let (pake, msg_a) = ReceiverPake::start("Hunter-2", new_share_id(), &recv, &host);
    let (msg_b, host_key) = host_pake_respond("Hunter-2", share, &recv, &host, &msg_a).unwrap();
    let recv_key = pake.finish(&msg_b).unwrap();
    assert!(!host_key.verify_receiver(&recv_key.receiver_confirmation()));
}
