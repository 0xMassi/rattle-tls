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
| news.ycombinator.com | 7.6 | 170.6 | 176.5 | 343.6 | 716.9 |
| www.rust-lang.org (301) | 0.8 | 2.6 | 19.6 | 3.4 | 26.6 |
| httpbin.org | 0.7 | 104.6 | 109.4 | 104.8 | 320.4 |

Google sits 0.6 ms away yet its handshake takes 19.5 ms, and loading the system CA store alone takes 17.8 ms here. So about 18 ms of every curl handshake is the client loading trust anchors, not the network. A Rattle client that loads its roots once will look faster for that reason alone: compare the handshake minus the RTT.
