# webclaw-rattle

Private spike: can [Rattle](https://github.com/anthropics/rattle) carry a webclaw fetch path (TCP + TLS + HTTP), and what does it cost in latency?

## What Rattle gives us (read 2026-12-18)

- Rust dialect with `requires`/`ensures` contracts, proved down to x86 bytes. `rattle build --unproved` skips proofs.
- Target: x86-64 Linux only, static musl. No macOS, no arm64.
- Toolchain: no prebuilt release. Bootstrap from source takes 4-6 h on 12 cores, 32 GiB RAM, AVX2, Bazel.
- std: Linux socket syscalls (`os::linux` wrappers) and IPv4/IPv6 address parsing. No TLS, no crypto, no `mmap`.
- FFI: `extern "C"` and `extern "Rust"`. Foreign contracts become axioms, so a binary that calls them gets no end-to-end theorem.

## Plan

1. Baseline: time DNS, TCP connect, TLS handshake and first byte for a URL list, from a plain C/Rust client on the same host.
2. Rattle TCP + HTTP/1.1 over a socket, TLS through FFI (BoringSSL or rustls), same timings.
3. Replace TLS pieces in Rattle one at a time, starting with the record layer.

## Lab machine

- Linux x86-64 VM (16 vCPU, 64 GB RAM, Ubuntu 24.04).
- Toolchain: `~/rattle`, bootstrap log in `~/setup.log`, compiler lands in `~/rattle/rattle/build/rattle`.

## Baseline (2026-12-18, Linux x86-64, curl 8.5.0 + OpenSSL 3.0.13, TLS 1.3, HTTP/1.1, 10 fresh connections per URL)

`bench/baseline.sh` writes `bench/baseline.csv`. Medians in ms; `tls` is the handshake alone, `ttfb` is request sent to first byte.

| url | dns | connect | tls | ttfb | total |
|---|---|---|---|---|---|
| example.com | 0.6 | 15.0 | 21.0 | 14.4 | 55.8 |
| www.cloudflare.com | 0.6 | 9.4 | 20.1 | 19.6 | 97.9 |
| github.com | 1.8 | 38.2 | 42.3 | 40.5 | 312.2 |
| en.wikipedia.org | 0.7 | 35.0 | 40.7 | 45.6 | 339.4 |
| www.google.com | 0.7 | 0.6 | 19.5 | 41.2 | 62.9 |
| news.ycombinator.com (9 of 10 succeeded) | 14.2 | 171.8 | 177.5 | 343.7 | 708.6 |
| www.rust-lang.org (301) | 0.8 | 2.6 | 19.6 | 3.4 | 26.6 |
| httpbin.org | 0.7 | 104.6 | 109.4 | 104.8 | 320.4 |

Loading the system CA store costs the client about 18 ms, but curl does it while it waits for the server's reply, so it only shows on servers closer than that. Measured over 10 connections each, full store against a file with a few roots: google.com (0.6 ms away) drops from 19.3 to 5.2 ms, github.com (38 ms away) stays at 42.2 against 42.1. Compare a Rattle client with curl on the few-roots setup, or on servers more than 20 ms away.

## Crypto

`crypto/` holds the TLS primitives as `.rs` files, which Rattle reads in its Rust dialect and rustc can test before the Rattle compiler is built:

    rustc --edition 2024 --test -O -C overflow-checks=on crypto/src/lib.rs -o /tmp/crypto && /tmp/crypto

- `sha256`: checked against NIST messages and Python's hashlib.
- `hmac`: HMAC-SHA256, checked against RFC 4231.
- `hkdf`: extract and expand, checked against RFC 5869. TLS 1.3's `Expand-Label` goes on top.
- `chacha20`, `poly1305`, `chacha20poly1305`: checked against RFC 8439, OpenSSL (every length to 200) and, for Poly1305, 25,000 random cases against big-number arithmetic. `open` checks the tag before it decrypts.

None of these has been compiled or proved by Rattle yet. The proofs will cover memory safety; functional contracts need a move to `.rt`.
