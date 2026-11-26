<p align="center"><img src=".github/banner.svg" width="100%" alt="QuantumSafe-SMB-Link: hybrid post-quantum handshake"/></p>

<p align="center">
  <img src="https://img.shields.io/badge/RUST-2021-061219?style=flat-square&logo=rust&logoColor=ffb547&labelColor=061219&color=3fd1c9" alt="Rust 2021"/>
  <img src="https://img.shields.io/badge/KEM-KYBER--768-061219?style=flat-square&labelColor=061219&color=ffb547" alt="Kyber-768"/>
  <img src="https://img.shields.io/badge/SIG-DILITHIUM-061219?style=flat-square&labelColor=061219&color=3fd1c9" alt="Dilithium"/>
</p>

## ◈ Mission brief

A large enough quantum computer could break the key exchanges that protect today's file-sharing links. QuantumSafe-SMB-Link runs a **hybrid handshake**: classical **X25519** and post-quantum **Kyber-768** side by side. The session stays secure as long as either one holds.

## ◈ Handshake sequence

```
CLIENT                                          SERVER
  │  ClientHello  ▸ x25519_pub · kyber_pub        │
  │ ───────────────────────────────────────────▶  │  encapsulate + ECDH
  │  ServerHello  ▸ x25519_pub · kyber_ct         │
  │ ◀───────────────────────────────────────────  │
  │  decapsulate + ECDH                           │
  │                                               │
  └─▶ HKDF-SHA256( transcript hash ) ─▶ TX / RX keys ─▶ ChaCha20-Poly1305
```

| Stage | What happens |
|---|---|
| `01 · exchange` | Both sides trade X25519 and Kyber-768 key material |
| `02 · derive` | Shared secrets go through HKDF-SHA256, salted with the transcript hash |
| `03 · split` | Each side gets matching transmit and receive keys |
| `04 · seal` | Traffic is encrypted with ChaCha20-Poly1305; Dilithium can sign the hellos |

## ◈ Ship systems

| Module | Role |
|---|---|
| `src/main.rs` | Runs the full handshake end to end |
| `src/kem.rs` | Hybrid KEM and ECDH layer (`ClientHello`, `ServerHello`, `Shared`) |
| `src/aead.rs` | Key derivation and AEAD helpers |
| `src/sig.rs` | Dilithium signature helpers |
| `src/net.rs` | Async networking on Tokio |
| `docs/protocol.md` | Full protocol walkthrough |

## ◈ Launch sequence

```bash
cargo run --bin gen-server-keys   # generate server key pair
cargo run --bin gen-client-keys   # generate client key pair
cargo run                         # run the handshake
```

## ◈ Payload

`pqcrypto-kyber` · `pqcrypto-dilithium` · `x25519-dalek` · `chacha20poly1305` · `hkdf` · `sha2` · `tokio` · `clap`

---

<p align="center"><sub>CREW: <a href="https://github.com/tarek-kaadan">Tarek Kaadan</a> and collaborators · END OF TRANSMISSION</sub></p>
<p align="center"><sub>3D lock emoji from <a href="https://github.com/microsoft/fluentui-emoji">Microsoft Fluent Emoji</a> (MIT License)</sub></p>
