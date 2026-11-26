# 🔐 QuantumSafe-SMB-Link

A Rust implementation of a **hybrid post-quantum handshake** for securing file-sharing (SMB-style) links. It combines classical **X25519** with **Kyber-768**, so the session stays secure as long as *either* scheme holds.

![Rust](https://img.shields.io/badge/Rust-2021-000000?style=flat-square&logo=rust)
![Kyber](https://img.shields.io/badge/KEM-Kyber--768-6d28d9?style=flat-square)
![Dilithium](https://img.shields.io/badge/Signatures-Dilithium-2563eb?style=flat-square)

## How it works

```
Client                                   Server
  │  ClientHello (X25519 pub, Kyber pub)   │
  │ ─────────────────────────────────────▶ │  encapsulate + ECDH
  │  ServerHello (X25519 pub, Kyber ct)    │
  │ ◀───────────────────────────────────── │
  │  decapsulate + ECDH                    │
  │                                        │
  └── HKDF-SHA256(transcript hash) ──▶ TX / RX keys ──▶ ChaCha20-Poly1305
```

1. Both sides exchange X25519 and Kyber-768 key material.
2. The shared secrets are combined and run through **HKDF-SHA256**, salted with a hash of the handshake transcript.
3. Each side derives matching transmit/receive keys for **ChaCha20-Poly1305** encryption.
4. **Dilithium** signatures are available for authenticating the handshake.

## Project layout

| Path | Purpose |
|---|---|
| `src/main.rs` | Runs the full handshake end to end |
| `src/kem.rs` | Hybrid KEM / ECDH layer (`ClientHello`, `ServerHello`) |
| `src/aead.rs` | Key derivation and AEAD helpers |
| `src/sig.rs` | Dilithium signature helpers |
| `src/net.rs` | Networking (Tokio) |
| `docs/protocol.md` | Detailed protocol walkthrough |

## Getting started

```bash
# generate key pairs
cargo run --bin gen-server-keys
cargo run --bin gen-client-keys

# run the handshake
cargo run
```

## Built with

`pqcrypto-kyber` · `pqcrypto-dilithium` · `x25519-dalek` · `chacha20poly1305` · `hkdf` · `tokio` · `clap`

## Team

Built by [Tarek Kaadan](https://github.com/tarek-kaadan) with collaborators.
