<p align="center"><img src=".github/banner.svg" width="100%" alt="QuantumSafe-SMB-Link: hybrid post-quantum handshake"/></p>

<p align="center">
  <img src="https://img.shields.io/badge/RUST-2021-061219?style=flat-square&logo=rust&logoColor=ffb547&labelColor=061219&color=3fd1c9" alt="Rust 2021"/>
  <img src="https://img.shields.io/badge/KEM-KYBER--768-061219?style=flat-square&labelColor=061219&color=ffb547" alt="Kyber-768"/>
  <img src="https://img.shields.io/badge/ECDH-X25519-061219?style=flat-square&labelColor=061219&color=3fd1c9" alt="X25519"/>
  <img src="https://img.shields.io/badge/SIG-DILITHIUM2-061219?style=flat-square&labelColor=061219&color=ffb547" alt="Dilithium2"/>
  <img src="https://img.shields.io/badge/AEAD-CHACHA20--POLY1305-061219?style=flat-square&labelColor=061219&color=3fd1c9" alt="ChaCha20-Poly1305"/>
  <img src="https://img.shields.io/badge/TESTS-5_PASSING-061219?style=flat-square&labelColor=061219&color=ffb547" alt="5 tests passing"/>
</p>

<p align="center"><b>A post-quantum encrypted tunnel for SMB file sharing.</b><br/>
Run a small client shim next to your SMB app and a server next to your file share. Everything between them is protected by a hybrid Kyber-768 + X25519 key exchange, mutual Dilithium2 authentication and ChaCha20-Poly1305 encryption.</p>

> [!WARNING]
> This is a research and teaching project. It has not been audited. Don't rely on it to protect sensitive data yet.

### Contents

| | | Section | |
|---|---|---|---|
| <img src=".github/emoji/satellite.png" width="24" height="24" alt=""/> | 01 | [Mission brief](#mission-brief) | What it is and why it exists |
| <img src=".github/emoji/rocket.png" width="24" height="24" alt=""/> | 02 | [Launch sequence](#launch-sequence) | Quick start |
| <img src=".github/emoji/tools.png" width="24" height="24" alt=""/> | 03 | [Ship schematics](#ship-schematics) | Architecture |
| <img src=".github/emoji/antenna.png" width="24" height="24" alt=""/> | 04 | [Comms protocol](#comms-protocol) | Handshake and wire format |
| <img src=".github/emoji/laptop.png" width="24" height="24" alt=""/> | 05 | [Command console](#command-console) | CLI reference |
| <img src=".github/emoji/shield.png" width="24" height="24" alt=""/> | 06 | [Deflector shields](#deflector-shields) | Security model |
| <img src=".github/emoji/gear.png" width="24" height="24" alt=""/> | 07 | [Engineering bay](#engineering-bay) | Build, test and project layout |
| <img src=".github/emoji/scroll.png" width="24" height="24" alt=""/> | 08 | [Flight rules](#flight-rules) | Coding standards |
| <img src=".github/emoji/map.png" width="24" height="24" alt=""/> | 09 | [Star map](#star-map) | Roadmap |
| <img src=".github/emoji/chat.png" width="24" height="24" alt=""/> | 10 | [Open channel](#open-channel) | FAQ and troubleshooting |

<br/>

<a id="mission-brief"></a>
<img src=".github/section-01.svg" width="100%" alt="01 Mission brief: what it is and why it exists"/>

### The problem

SMB, the protocol behind Windows file shares and Samba, relies on classical cryptography. Attackers can record encrypted traffic today and decrypt it later, once a large enough quantum computer exists. This is known as **harvest now, decrypt later**.

### The answer

QuantumSafe-SMB-Link wraps SMB traffic in a tunnel whose keys come from **two** key exchanges at once:

- **Kyber-768**, a lattice-based key encapsulation mechanism designed to resist quantum attacks
- **X25519**, the well-tested classical elliptic-curve exchange

Both secrets are fed into one key derivation, so an attacker has to break **both** to read the traffic. Each side also proves its identity with a **Dilithium2** post-quantum signature over the whole handshake. That stops man-in-the-middle and downgrade attacks.

Your SMB client and server don't change at all. They just talk to the tunnel instead of to each other.

### Key features

| | Feature | |
|---|---|---|
| <img src=".github/emoji/shuffle.png" width="22" height="22" alt=""/> | **Hybrid key exchange** | Kyber-768 plus X25519, with a pq-only mode when you want it |
| <img src=".github/emoji/id-card.png" width="22" height="22" alt=""/> | **Mutual authentication** | Both peers sign the transcript with pinned Dilithium2 keys |
| <img src=".github/emoji/receipt.png" width="22" height="22" alt=""/> | **Transcript binding** | Keys are derived from a SHA-256 hash of every handshake byte, including the negotiated suite |
| <img src=".github/emoji/lock.png" width="22" height="22" alt=""/> | **Authenticated encryption** | ChaCha20-Poly1305 with separate keys per direction |
| <img src=".github/emoji/repeat.png" width="22" height="22" alt=""/> | **Replay protection** | Frames must arrive with strictly increasing nonces |
| <img src=".github/emoji/bolt.png" width="22" height="22" alt=""/> | **Async I/O** | Tokio, one task per connection and per direction |
| <img src=".github/emoji/test-tube.png" width="22" height="22" alt=""/> | **Built-in self-test** | `handshake-test` runs a full handshake in memory |

<br/>

<a id="launch-sequence"></a>
<img src=".github/section-02.svg" width="100%" alt="02 Launch sequence: quick start"/>

### Requirements

- A recent stable Rust toolchain ([rustup.rs](https://rustup.rs))
- An SMB server to protect (Windows file sharing or Samba)
- A C compiler, which the PQ crates use at build time (MSVC on Windows, `gcc` or `clang` elsewhere)

### 1. Build

```bash
git clone https://github.com/tarek-kaadan/QuantumSafe-SMB-Link.git
cd QuantumSafe-SMB-Link
cargo build --release
```

The binary is `target/release/QuantumSafe-SMB-Link` (`.exe` on Windows).

### 2. Check the handshake

```bash
cargo run --release -- handshake-test               # hybrid mode
cargo run --release -- handshake-test --hybrid off  # pq-only mode
```

You should see `handshake self-test passed`.

### 3. Generate identity keys

Each side needs its own Dilithium2 key pair. Generate fresh keys. **Don't use the `.bin` files in this repo** (see [Deflector shields](#deflector-shields)).

```bash
QuantumSafe-SMB-Link keygen --secret-out server.sk --public-out server.pk
QuantumSafe-SMB-Link keygen --secret-out client.sk --public-out client.pk
```

Then swap the **public** keys: copy `client.pk` to the server machine and `server.pk` to the client machine. Secret keys never leave their own machine.

### 4. Start the server, next to the SMB share

```bash
QuantumSafe-SMB-Link server \
  --bind 0.0.0.0:7445 \
  --forward 127.0.0.1:445 \
  --server-sk server.sk \
  --client-pk client.pk
```

### 5. Start the client, next to the SMB app

```bash
QuantumSafe-SMB-Link client \
  --bind 127.0.0.1:1445 \
  --connect <server-ip>:7445 \
  --client-sk client.sk \
  --server-pk server.pk
```

### 6. Connect your SMB app to the tunnel

Point your SMB client at `127.0.0.1` port `1445`. For example, with Samba's `smbclient`:

```bash
smbclient //127.0.0.1/share -p 1445 -U <user>
```

```
SMB app ─▶ 127.0.0.1:1445 ═══ encrypted tunnel :7445 ═══▶ server ─▶ 127.0.0.1:445 SMB share
```

<br/>

<a id="ship-schematics"></a>
<img src=".github/section-03.svg" width="100%" alt="03 Ship schematics: architecture"/>

### Topology

```
 ┌──────────── CLIENT MACHINE ────────────┐                 ┌──────────── SERVER MACHINE ─────────────┐
 │                                        │                 │                                         │
 │  SMB app ──▶ client shim :1445         │   TCP :7445     │  server :7445 ──▶ SMB server :445       │
 │              (plaintext, loopback)  ═══╪═════════════════╪═══ (encrypted)    (plaintext, loopback)  │
 │                                        │  PQ handshake   │                                         │
 │                                        │  + AEAD frames  │                                         │
 └────────────────────────────────────────┘                 └─────────────────────────────────────────┘
```

Plaintext SMB only ever travels over loopback. The network between the machines only sees the handshake and encrypted frames.

### Connection lifecycle

1. The **client** accepts a local SMB connection and dials the server.
2. Both sides run the **handshake** (see [Comms protocol](#comms-protocol)) and derive session keys.
3. The **server** opens a connection to the real SMB backend (`--forward`).
4. `pump_streams` starts two tasks per connection:
   - **outbound**: reads up to 16 KiB from the local socket, seals it, and writes a frame to the tunnel
   - **inbound**: reads frames from the tunnel, checks the nonce order, opens them, and writes plaintext locally
5. The connection ends when either side closes or any check fails.

Every connection gets its own handshake and its own keys. Nothing is shared between connections.

### Modules

| Module | Responsibility | Key items |
|---|---|---|
| [`src/main.rs`](src/main.rs) | CLI parsing, logging setup, key loading | `Cli`, `Cmd`, `load_key` |
| [`src/net.rs`](src/net.rs) | Listeners, handshake state machines, framing, stream pumping | `run_server`, `run_client`, `client_handshake`, `server_handshake`, `pump_streams` |
| [`src/kem.rs`](src/kem.rs) | Message types, TLV encoding, transcript, hybrid KEM | `ClientHello`, `ServerHello`, `ClientAuth`, `Capabilities`, `ChosenSuite`, `build_transcript` |
| [`src/aead.rs`](src/aead.rs) | HKDF key schedule, nonce counter, ChaCha20-Poly1305 | `SessionKeys`, `NonceTicker`, `aead_seal`, `aead_open` |
| [`src/sig.rs`](src/sig.rs) | Dilithium2 key generation, signing, verification | `generate_keys`, `sign_detached`, `verify_detached` |
| `src/gen_*_keys.rs` | Legacy key generators with fixed output paths | prefer the `keygen` subcommand |

<br/>

<a id="comms-protocol"></a>
<img src=".github/section-04.svg" width="100%" alt="04 Comms protocol: handshake and wire format"/>

### Handshake sequence

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C: new X25519 + Kyber-768 ephemeral keys
    C->>S: ClientHello (random, x25519_pub, kyber_pub, capabilities)
    Note over S: check caps · encapsulate to kyber_pub · X25519 DH<br/>build transcript · sign with server Dilithium2 key
    S->>C: ServerHello (random, x25519_pub, kyber_ct, chosen_suite, signature)
    Note over C: check suite · verify server signature<br/>decapsulate · X25519 DH · derive keys
    C->>S: ClientAuth (signature over the same transcript)
    Note over S: verify client signature · derive keys
    C-->>S: encrypted frames, both directions
```

### Handshake message header

Every handshake message starts with a 10-byte header. **Handshake integers are big-endian.**

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `QSLH` ClientHello · `QSLS` ServerHello · `QSLA` ClientAuth |
| 4 | 2 | version | `1` |
| 6 | 4 | payload length | at most 64 KiB |

### Message bodies

**ClientHello**

| Field | Size |
|---|---|
| `random` | 32 |
| `x25519_pub` | 32 |
| `kyber_pub` length + bytes | 2 + n |
| `capabilities` length + TLV bytes | 2 + n |

**ServerHello**

| Field | Size |
|---|---|
| `random` | 32 |
| `x25519_pub` | 32 |
| `kyber_ct` length + bytes | 2 + n |
| `chosen_suite` length + TLV bytes | 2 + 9 |
| `signature` length + bytes | 2 + n |

**ClientAuth**: `signature` length (2) + bytes.

### Capability TLVs

Each TLV is `tag (u16) · length (u16) · value`. Unknown tags are skipped, so new tags can be added without breaking older peers.

| Tag | Name | Value |
|---|---|---|
| `0x0001` | KEM list | list of u16 IDs (`0x0001` = Kyber-768) |
| `0x0002` | Signature list | list of u16 IDs (`0x0001` = Dilithium2) |
| `0x0003` | Hybrid | 1 byte, `0` or `1` |
| `0x0004` | PQ required | 1 byte, `0` or `1` |
| `0x0101` | Chosen suite | KEM u16 · signature u16 · hybrid u8 |

Hybrid mode is used only when **both** sides ask for it.

### Transcript and key schedule

```
transcript = "QSL1" ‖ client_random ‖ server_random ‖ client_x25519 ‖ server_x25519
                    ‖ kyber_pub ‖ kyber_ct ‖ capabilities ‖ chosen_suite

preauth    = SHA-256(transcript)
ikm        = x25519_shared (hybrid only) ‖ kyber_shared
prk        = HKDF-Extract(salt = preauth, ikm)
key_a      = HKDF-Expand(prk, "outgoing v1", 32)
key_b      = HKDF-Expand(prk, "incoming v1", 32)

client: send with key_a, receive with key_b
server: send with key_b, receive with key_a
```

Both signatures cover the full transcript, including the capabilities and the chosen suite. An attacker who strips "hybrid" or swaps algorithms makes signature verification fail.

### Data frames

After the handshake, all traffic is sent as frames. **Frame integers are little-endian.**

| Field | Size | Notes |
|---|---|---|
| length | 4 | `8 + ciphertext length` |
| nonce | 8 | per-direction counter starting at 0 |
| ciphertext | n | ChaCha20-Poly1305 output, including the 16-byte tag |

- **AEAD nonce (12 bytes):** 4 zero bytes followed by the 8-byte counter, big-endian
- **AAD:** the ASCII string `QuantumSafe-SMB-Link v1`
- **Ordering:** the receiver rejects any frame whose nonce isn't greater than the last one

<br/>

<a id="command-console"></a>
<img src=".github/section-05.svg" width="100%" alt="05 Command console: CLI reference"/>

```
QuantumSafe-SMB-Link <COMMAND>

Commands:
  handshake-test   Run a full handshake in memory and check the keys match
  server           Accept tunnel peers and forward them to an SMB server
  client           Accept local SMB apps and tunnel them to a server
  keygen           Generate a Dilithium2 identity key pair
```

### `server`

| Option | Default | Description |
|---|---|---|
| `--bind <ADDR>` | `0.0.0.0:7445` | Address the tunnel listens on |
| `--forward <ADDR>` | `127.0.0.1:445` | SMB server to forward decrypted traffic to |
| `--server-sk <PATH>` | required | This server's Dilithium2 secret key |
| `--client-pk <PATH>` | required | The trusted client's Dilithium2 public key |
| `--hybrid <on\|off>` | `on` | Allow hybrid X25519 + Kyber mode |

### `client`

| Option | Default | Description |
|---|---|---|
| `--bind <ADDR>` | `127.0.0.1:1445` | Local address your SMB app connects to |
| `--connect <ADDR>` | `127.0.0.1:7445` | The tunnel server |
| `--client-sk <PATH>` | required | This client's Dilithium2 secret key |
| `--server-pk <PATH>` | required | The trusted server's Dilithium2 public key |
| `--hybrid <on\|off>` | `on` | Request hybrid X25519 + Kyber mode |

### `keygen`

| Option | Description |
|---|---|
| `--secret-out <PATH>` | Where to write the secret key (2,560 bytes) |
| `--public-out <PATH>` | Where to write the public key (1,312 bytes) |

### `handshake-test`

| Option | Default | Description |
|---|---|---|
| `--hybrid <on\|off>` | `on` | Mode to test |

### Logging

Logs go to stderr through `tracing`. The default level is `info`. Set `RUST_LOG` to change it:

```bash
RUST_LOG=debug QuantumSafe-SMB-Link server ...
```

<br/>

<a id="deflector-shields"></a>
<img src=".github/section-06.svg" width="100%" alt="06 Deflector shields: security model"/>

> [!CAUTION]
> The `client_*.bin` and `server_*.bin` files in the repository root are **demo keys**. They're public, so anyone can impersonate a peer that uses them. Always generate your own with `keygen`.

### What it protects against

| Threat | Defence |
|---|---|
| Harvest now, decrypt later | Session keys depend on Kyber-768, which is designed to resist quantum attacks |
| A flaw in Kyber | In hybrid mode, X25519 still has to be broken too |
| Man-in-the-middle | Both peers sign the transcript with pinned Dilithium2 keys |
| Downgrade attacks | Capabilities and the chosen suite are part of the signed transcript |
| Tampering | Every frame is authenticated with Poly1305; the AAD binds frames to this protocol |
| Replay and reordering | Nonces must strictly increase within a connection |
| Stolen identity key | Session keys come from per-connection ephemeral keys, so recorded sessions stay safe (forward secrecy) |

### Trust model

There's no certificate authority. Each side is configured with exactly **one** trusted peer public key, which you exchange out of band. Losing a secret key means generating a new pair and redistributing the public key.

### Known limitations

- Secret keys are stored unencrypted on disk. Protect them with file permissions.
- Key material isn't wiped from memory after use.
- There are no handshake timeouts, so slow or idle peers keep a connection open.
- Frame sizes and timing are visible on the network.
- There's no rekeying within a long-lived connection.
- It uses round-3 Kyber and Dilithium, not the final NIST standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204).

### Reporting a vulnerability

Please don't open a public issue for security problems. Contact the maintainer privately through the email on [their GitHub profile](https://github.com/tarek-kaadan).

<br/>

<a id="engineering-bay"></a>
<img src=".github/section-07.svg" width="100%" alt="07 Engineering bay: build, test and project layout"/>

### Project layout

```
QuantumSafe-SMB-Link/
├── src/
│   ├── main.rs              CLI entry point
│   ├── net.rs               networking, handshake, framing
│   ├── kem.rs               messages, TLVs, transcript, hybrid KEM
│   ├── aead.rs              key schedule and AEAD
│   ├── sig.rs               Dilithium2 signatures
│   ├── gen_server_keys.rs   legacy key generator
│   └── gen_client_keys.rs   legacy key generator
├── docs/protocol.md         notes on the original in-memory prototype
├── PQ_SMB_Documentation.pdf project report
├── .cargo/config.toml       build flags
└── Cargo.toml
```

### Everyday commands

| Command | What it does |
|---|---|
| `cargo build --release` | Optimised build |
| `cargo test` | Run the test suite |
| `cargo fmt` | Format the code |
| `cargo clippy --all-targets` | Lint |
| `cargo run -- handshake-test` | End-to-end handshake check |

### Test suite

| Test | Module | Checks |
|---|---|---|
| `capabilities_roundtrip` | `kem` | Capability TLVs encode and decode losslessly |
| `chosen_suite_roundtrip` | `kem` | The chosen suite encodes and decodes losslessly |
| `session_keys_match_between_roles` | `aead` | Client and server derive mirrored keys |
| `roundtrip` | `sig` | Dilithium2 sign and verify |
| `handshake_roundtrip` | `net` | A full handshake over real TCP sockets |

### Build flags

`.cargo/config.toml` sets `-Ctarget-cpu=native` for faster local builds. Binaries built this way may not run on a different CPU. To build a portable binary, override the flags:

```bash
RUSTFLAGS="" cargo build --release
```

### Dependencies

| Crate | Purpose |
|---|---|
| `pqcrypto-kyber`, `pqcrypto-dilithium`, `pqcrypto-traits` | Post-quantum KEM and signatures |
| `x25519-dalek` | Classical ECDH |
| `chacha20poly1305` | Authenticated encryption |
| `hkdf`, `sha2` | Key derivation and transcript hashing |
| `rand_core` | OS randomness |
| `tokio`, `bytes` | Async networking |
| `clap` | Command-line parsing |
| `anyhow`, `thiserror` | Error handling |
| `tracing`, `tracing-subscriber` | Logging |
| `serde` | Serialisation |

<br/>

<a id="flight-rules"></a>
<img src=".github/section-08.svg" width="100%" alt="08 Flight rules: coding standards"/>

These rules apply to every change. A pull request that breaks one should say why.

### Formatting and linting

- Run `cargo fmt` before every commit. Default `rustfmt` settings, no exceptions.
- `cargo clippy --all-targets -- -D warnings` must pass.
- Keep `cargo test` green. Never commit with failing or ignored tests.

### Naming

| Item | Convention | Example |
|---|---|---|
| Modules, functions, variables | `snake_case` | `server_handshake`, `preauth_hash` |
| Types and enums | `PascalCase` | `ClientHello`, `KemAlgorithm` |
| Constants | `SCREAMING_SNAKE_CASE` | `MAX_HANDSHAKE_LEN` |
| Wire magic values | 4 ASCII bytes starting with `QSL` | `QSLH` |
| HKDF labels | lowercase words plus a version | `"outgoing v1"` |

### Errors

- Return `anyhow::Result` from fallible functions. Use `?` to propagate.
- Add context to every I/O and parsing error with `.with_context(...)`, naming what failed: `"failed to read key {path}"`.
- Validate untrusted input with `ensure!` or `bail!` **before** indexing. Never index a slice you haven't length-checked.
- No `unwrap()` or `expect()` outside tests, unless failure is impossible by construction. Leave a comment when it is (for example HKDF expanding a fixed 32-byte output).
- Error messages are lowercase, have no trailing period, and say what was expected: `"expected ServerHello but got {kind:?}"`.

### Cryptography

- **Never roll your own primitives.** Use the audited RustCrypto and PQClean-based crates already in the tree.
- Randomness comes from `OsRng` only.
- Every new handshake field must be added to `build_transcript`, so it's covered by both signatures.
- Never reuse a nonce under the same key. Nonces come from `NonceTicker` only.
- Keep secret material out of logs, including at `debug` level. Log modes and peers, never keys or shared secrets.
- Derive new keys with a new, versioned HKDF label. Never reuse an existing one.

### Wire format

- Handshake integers are big-endian. Frame headers are little-endian. Don't mix them inside a message.
- Each new capability gets a new TLV tag. Never change the meaning of an existing tag.
- Any incompatible change bumps `PROTOCOL_VERSION` and the transcript prefix (`QSL1` → `QSL2`).
- Every encoder needs a matching decoder and a round-trip test.

### Async and networking

- One `tokio::spawn` per connection. Don't block inside async code.
- Bound every allocation sized by the peer (see `MAX_HANDSHAKE_LEN`).
- Log with `tracing`: `info` for lifecycle events, `debug` for protocol detail, `warn` for dropped connections.

### Tests

- Every bug fix comes with a test that fails without the fix.
- Unit tests live next to the code in a `#[cfg(test)] mod tests`.
- Tests generate fresh keys with `sig::generate_keys()`. Never read key files from disk in tests.

### Git workflow

- Branch from `master` with a descriptive name: `feat/handshake-timeouts`, `fix/frame-eof`.
- Write commit messages in the imperative mood, under 72 characters: `Add handshake timeout`.
- Open a pull request. Merge only once tests, fmt and clippy are green.
- Never commit secret keys. Add new key file patterns to `.gitignore`.

<br/>

<a id="star-map"></a>
<img src=".github/section-09.svg" width="100%" alt="09 Star map: roadmap"/>

<img src=".github/emoji/done.png" width="18" height="18" alt=""/> done &nbsp;·&nbsp; <img src=".github/emoji/planned.png" width="18" height="18" alt=""/> planned

| Status | Item |
|---|---|
| <img src=".github/emoji/done.png" width="20" height="20" alt=""/> | Hybrid Kyber-768 + X25519 handshake |
| <img src=".github/emoji/done.png" width="20" height="20" alt=""/> | Mutual Dilithium2 authentication over the full transcript |
| <img src=".github/emoji/done.png" width="20" height="20" alt=""/> | ChaCha20-Poly1305 framed tunnel with replay protection |
| <img src=".github/emoji/done.png" width="20" height="20" alt=""/> | Client and server modes for SMB forwarding |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Remove the demo `.bin` keys from the repo and add `*.sk` to `.gitignore` |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Bring the codebase to clean `cargo fmt` and `clippy -D warnings`, enforced in CI |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Handshake and idle timeouts |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Wipe key material from memory after use (`zeroize`) |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Clean shutdown without warning logs when a peer closes |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Rekeying for long-lived connections |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Migrate to ML-KEM-768 and ML-DSA (FIPS 203 / 204) |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Support several trusted client keys on one server |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Retire the legacy `gen-*-keys` binaries in favour of `keygen` |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Update `docs/protocol.md` to match the current protocol |
| <img src=".github/emoji/planned.png" width="20" height="20" alt=""/> | Add a license |

<br/>

<a id="open-channel"></a>
<img src=".github/section-10.svg" width="100%" alt="10 Open channel: FAQ and troubleshooting"/>

<details>
<summary><b>The server logs <code>signature verification failed</code></b></summary>
<br/>
The two sides don't trust each other's keys. Check that the server's <code>--client-pk</code> is the public half of the client's <code>--client-sk</code>, and that the client's <code>--server-pk</code> matches the server's <code>--server-sk</code>.
</details>

<details>
<summary><b>I get <code>failed to bind</code></b></summary>
<br/>
The port is already in use, or needs admin rights. Port 445 is usually taken by the OS's own SMB service, which is why the client listens on 1445 by default. Pick a free port with <code>--bind</code>.
</details>

<details>
<summary><b>I get <code>protocol version mismatch</code></b></summary>
<br/>
The client and server were built from incompatible versions. Rebuild both from the same commit.
</details>

<details>
<summary><b>The binary crashes with "illegal instruction" on another machine</b></summary>
<br/>
It was built with <code>-Ctarget-cpu=native</code>. Rebuild with <code>RUSTFLAGS="" cargo build --release</code>.
</details>

<details>
<summary><b>Why hybrid instead of post-quantum only?</b></summary>
<br/>
Post-quantum algorithms are newer and less battle-tested. Hybrid mode means a weakness in Kyber alone doesn't expose your traffic, because X25519 still has to be broken too. Use <code>--hybrid off</code> on either side to force pq-only mode.
</details>

<details>
<summary><b>Can the server accept more than one client?</b></summary>
<br/>
Yes, it accepts any number of connections. Today they must all use the same trusted client key pair. Multiple trusted keys are on the roadmap.
</details>

<details>
<summary><b>Does this work with things other than SMB?</b></summary>
<br/>
The tunnel forwards any TCP stream. SMB is the target, but you can point <code>--forward</code> at any TCP service.
</details>

---

<p align="center"><sub>CREW: <a href="https://github.com/tarek-kaadan">Tarek Kaadan</a> · <a href="https://github.com/Ahmad-Abdellatif1">Ahmad Abdellatif</a> · END OF TRANSMISSION</sub></p>
<p align="center"><sub>3D emoji from <a href="https://github.com/microsoft/fluentui-emoji">Microsoft Fluent Emoji</a> (MIT License)</sub></p>
