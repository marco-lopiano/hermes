# Hermes

Hermes is a desktop app for sending and receiving project files from one computer to another. The whole idea behind is ro replicate the user experience of github and editing code to the world of CG and collaborating on a project. 
It's built around OpenUsd and fullt supports `.usd`, `.usda`, `.usdc` and `.usdz` files, textures (`.exr`, `.png`, `.jpg`, `.tx`, UDIM sequences) and audio (`.wav`, `.flac`, `.ogg`). There's no cloud storage in between and you don't need to set up port forwarding.

It is a single, self-contained Rust binary. The networking uses [iroh](https://iroh.computer) and the window uses [egui](https://github.com/emilk/egui). There is no Node or JavaScript build step.

## Features

- **Direct transfer between two computers.** Connections use QUIC with NAT hole-punching. If a direct connection isn't possible, traffic goes through an encrypted relay.
- **Verified, resumable transfers.** Every chunk is checked against its BLAKE3 hash. Downloads go to a store on disk, so files of many GB never have to fit in RAM. If a transfer is interrupted, the next sync picks up where it stopped.
- **Incremental sync.** When the receiver syncs again, files that already match in size and BLAKE3 hash are skipped. Only new or changed files are downloaded.
- **Folder layout kept exactly.** Each file is written to `<destination>/<path in project>`, so USD relative references, sublayers, payloads and UDIM texture paths still resolve.
- **Password protection with no secret in the link.** The link (`hermesticket://…`) only holds the share id, the host's address and the expiry time. The password is checked with SPAKE2, so it is never sent over the network in any form.
- **Expiry, revocation and lockout.** A share lasts 1 h, 6 h or 24 h. You can revoke it with one click. After 5 wrong passwords it locks.
- **History.** A panel at the bottom of each tab lists the shares you created and the projects you received. You can delete single entries or clear the list, and the history is still there after you restart. Passwords are never saved.
- **CG-aware ignore rules.** Hermes skips `.DS_Store`, `Thumbs.db`, `.git`, `.mayaSwatches`, `*.hip.lc`, `*.blend1`, and lock, swap and backup files.

## Build & run

You need a recent stable Rust toolchain (edition 2021).

```sh
cargo build --release
./target/release/hermes          # macOS / Linux
target\release\hermes.exe        # Windows
```

You can also start it with `cargo run --release`.

On Linux, the window and native dialogs need the usual desktop libraries. On Debian/Ubuntu, for example: `libgtk-3-dev libxkbcommon-dev libwayland-dev libx11-dev`.

For more detailed logs, set `RUST_LOG=hermes=debug` before starting the app.

### Tests

```sh
cargo test
```

| Test file | What it checks |
|---|---|
| `tests/manifest_tests.rs` | Path normalization, path-traversal rejection (`..`, absolute paths, drive letters, backslashes, symlink escapes), ignore rules, hashing |
| `tests/auth_expiry_tests.rs` | Ticket encoding (and that it contains no password), expiry, revocation, lockout after 5 attempts, the SPAKE2 handshake |
| `tests/history_tests.rs` | History survives a restart, deletions are saved, the list is capped, a corrupt file is backed up instead of crashing, no password is stored |
| `tests/transfer_e2e_tests.rs` | Two local iroh endpoints running a full sync, then an incremental re-sync that skips unchanged files, wrong password then lockout, expired and revoked shares, an unauthenticated peer blocked from blobs, an offline host |

## Usage

### Sending
1. Open the **Send** tab and click **Choose folder…** to pick the project root.
2. Keep the generated password or type your own, then choose how long the link stays valid.
3. Click **Create share link**. Hermes hashes the files and adds the share to the **Sent** history at the bottom. The form stays ready for the next share.
4. In that history entry, copy the link and the password, and send them to your collaborator **over two different channels**.
5. Keep Hermes open while they download. The entry shows connected peers, failed attempts and the time left. Click **Revoke** to stop the share immediately. **Delete** removes the entry and also stops the share if it is still active.

### Receiving
1. Open the **Receive** tab and paste the link. Hermes shows the project name and when the link expires.
2. Enter the password and choose a destination folder.
3. Click **Download / Sync**. You'll see progress for files, bytes, speed and the current file.
4. Each sync, successful or failed, is added to the **Received** history. Click **Sync again** in an entry to fill in its link and folder again; you only need to re-enter the password. Deleting an entry never deletes downloaded files.
5. To pick up later changes, sync into the same folder again. Only files that changed are downloaded.

## Architecture

```
src/
├── main.rs            tokio runtime + eframe window; shuts the host down cleanly on exit
├── lib.rs             module exports, unified AppError (thiserror)
├── config.rs          TTL presets, CG ignore rules, blob-store locations (OS cache dir)
├── manifest.rs        walkdir scanner, BLAKE3 hashing, validate_rel_path / safe_dest_path
├── history.rs         sent/received history saved as JSON in the OS data dir (no passwords)
├── auth.rs            ShareTicket, ShareSession (expiry/revoke/lockout), SPAKE2 + key confirmation
├── transfer.rs        iroh Endpoint + Router, control ALPN, iroh-blobs serving and sync
└── ui/                egui views; background tasks report back through a channel
```

The host runs one iroh `Endpoint` and a `Router` that handles two protocols (ALPNs):

- **`/hermes/auth-manifest/1`** sends frames of `postcard`-encoded data, each prefixed with its length as a big-endian `u32`. The receiver opens with `Hello{share_id, spake2_msg}` and the host answers with `Challenge{spake2_msg}`. The receiver then sends `Confirm{hmac}`, and the host replies with `Granted{host_hmac, manifest}` or `Rejected(reason)`.
  - The SPAKE2 identities include the share id and both peers' endpoint ids. QUIC TLS authenticates those endpoint ids.
  - An attempt counts against the lockout as soon as it starts, so several guesses sent at the same time can't get past the limit.
  - When the password is right, the receiver's endpoint id is added to the share's allowlist.
- **`iroh_blobs::ALPN`** serves data from an `FsStore` kept in the OS cache directory. Files are added to the store by reference, so large textures aren't copied. An event hook checks every connection and every request:
  - Only peers on an allowlist get a connection.
  - A peer can only fetch hashes from a share it authenticated for, and only while that share is neither revoked nor expired.
  - `get_many`, `push` and `observe` requests are turned off.

The receiver works in this order:
1. Checks the ticket's expiry against its own clock.
2. Authenticates and gets the manifest.
3. Checks **every** path before writing anything: no `..`, no absolute paths, no drive letters or `:`, no backslashes, no duplicates, and no symlinked directory leading out of the destination.
4. Skips files that already match.
5. Downloads the rest into a per-share store, so an interrupted download can resume.
6. Exports each file to `<file>.hermes-partial`, checks its BLAKE3 hash again, then renames it to the final name.
7. Deletes the per-share store after a successful sync.

### Known limitations
- A share only lasts while the app is open. Share state is kept in memory, so restarting Hermes makes old links stop working.
- A share is a snapshot from when it was created. To publish later changes, create a new share.
- Revoking stops new connections and new file requests. A file that is already downloading finishes.
- Files are added to the host's store by reference. If you edit a shared file while a share is active, downloads of that file fail the integrity check; they never deliver corrupted data. Create a new share after editing.
