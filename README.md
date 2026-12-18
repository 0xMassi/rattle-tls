# webclaw-rattle

Private spike: can [Rattle](https://github.com/anthropics/rattle) carry a webclaw fetch path (TCP + TLS + HTTP), and what does it cost in latency?

## What Rattle gives us (read 2026-12-18)

- Rust dialect with `requires`/`ensures` contracts, proved down to x86 bytes. `rattle build --unproved` skips proofs.
- Target: x86-64 Linux only, static musl. No macOS, no arm64.
- Toolchain: no prebuilt release. Bootstrap from source takes 4-6 h on 12 cores, 32 GiB RAM, AVX2, Bazel.
- std: `TcpStream`, a DNS resolver, files and clocks. No TLS, no crypto, no `mmap`.
- FFI: `extern "C"` and `extern "Rust"`. Foreign contracts become axioms, so a binary that calls them gets no end-to-end theorem.

## Plan

TLS is written in Rattle from scratch, not called through FFI.

1. Baseline: time DNS, TCP connect, TLS handshake and first byte for a URL list, from a plain C/Rust client on the same host.
2. TLS 1.3 + HTTP/1.1 client, same timings, first under rustc and then under Rattle.
3. Certificate checks, then proofs.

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

## Client

`client/` fetches one https URL and prints the same CSV columns as the baseline. Its `.rs` files are in Rattle's Rust dialect, so rustc can build and test them too:

    rustc --edition 2024 --test -O -C overflow-checks=on client/src/main.rs -o /tmp/t && /tmp/t
    rustc --edition 2024 -O client/src/main.rs -o /tmp/client && /tmp/client https://example.com/ body.html

On the lab machine, `client/build.sh OUTPUT` builds it with Rattle, without proofs. `RATTLE` picks another compiler, such as `build/stage2/rattle`.

**It does not check certificates.** The connection is encrypted, but anyone able to intercept it could pose as the site. Use it for measurements on public pages only.

- Offers only TLS 1.3 with X25519 and ChaCha20-Poly1305. No HelloRetryRequest, resumption, client certificates or key updates.
- `sha256`, `hmac`, `hkdf`, `chacha20poly1305`, `x25519`: checked against the RFC vectors, hashlib and OpenSSL.
- `tls`: key schedule checked against the RFC 8448 trace.

## First results (2026-12-18, Linux x86-64, client built by rustc)

`bench/compare.sh` takes turns between curl, curl without certificate checks (`-k`, the fair comparison, since the client checks none) and the client. 10 runs each, medians in ms, full data in `bench/rustc.csv`. All 80 client requests succeeded.

| site | tls curl | tls curl -k | tls client | total curl | total curl -k | total client |
|---|---|---|---|---|---|---|
| example.com | 21.1 | 14.4 | 10.8 | 46.9 | 39.2 | 34.7 |
| www.cloudflare.com | 20.1 | 13.0 | 10.3 | 98.5 | 87.0 | 88.7 |
| github.com | 42.4 | 41.5 | 38.7 | 313.0 | 311.5 | 310.0 |
| en.wikipedia.org | 40.8 | 38.2 | 35.2 | 341.4 | 338.6 | 333.6 |
| www.google.com | 19.5 | 3.8 | 1.1 | 57.5 | 43.9 | 39.5 |
| news.ycombinator.com | 177.8 | 179.4 | 171.2 | 722.6 | 715.7 | 686.4 |
| www.rust-lang.org | 19.6 | 6.7 | 4.5 | 27.2 | 13.8 | 11.5 |
| httpbin.org | 109.8 | 107.4 | 103.5 | 320.2 | 317.3 | 311.8 |

This is not a Rattle result yet: the compiler is still building.
