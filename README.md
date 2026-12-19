# webclaw-rattle

Private spike: can [Rattle](https://github.com/anthropics/rattle) carry a webclaw fetch path (TCP + TLS + HTTP), and what does it cost in latency?

**Answer so far (2026-12-19): yes, and nothing measurable.** The client, TLS included, builds with Rattle without a source change, fetches real sites as fast as the rustc build, and opens the same 15 of 18 hard sites. See [Built by Rattle](#built-by-rattle-2026-12-19). Proved so far: [SHA-256, SHA-384/512, HMAC, and HKDF](#hashes-hmac-and-hkdf-proved-2026-12-19).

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
- Toolchain: `~/rattle`, bootstrap log in `~/setup.log`, compiler lands in `~/rattle/rattle/build/rattle`. Finished on 2026-12-19 after 3 h 20 min, stages 4 and 5 equal.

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

On the lab machine, `client/build.sh OUTPUT -O3` builds it with Rattle, without proofs, and `client/unit.sh FOLDER` runs the unit tests built the same way. `RATTLE` picks another compiler, such as `build/stage2/rattle`. `client/build-early.sh OUTPUT client/src/main.rs` needs only the first-stage compiler, and gives a slow client.

It checks certificates against the system's trusted authorities (or `SSL_CERT_FILE`): signatures up to a root, dates, usage, the site's name, and that the server owns the key. `client/test_certificates.sh CLIENT` runs it against servers with good and bad certificates.

It also refuses revoked certificates. For each certificate below the root it takes the first usable evidence: the answer the server staples (OCSP), the authority's list (CRL), then a direct question to the authority (OCSP). With no usable evidence it refuses the site, except for certificates that live at most seven days and name no source. Evidence is kept for an hour in `~/.cache/webclaw-rattle`, and its signature is checked again on every use.

**It is still an experiment, with known gaps:** no Certificate Transparency, and no public suffix list. It refuses chains with name constraints, and sites named by IP address.

- Sends what Safari 18.4 sends: the TLS hello, the HTTP/2 settings and the headers. Over HTTP/1.1 the spelling and order of the headers were not compared with a real Safari.
- Speaks HTTP/2 when the server picks it, otherwise HTTP/1.1. One request per connection, no pushes. Unpacks gzip, deflate and brotli bodies.
- Follows up to 20 redirects and prints one line per request. Cookies go back only to the site that set them and are forgotten when the run ends. It runs no JavaScript.
- Works with TLS 1.3 only, with X25519 or P-256 and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, and zlib-compressed certificates. It also offers P-384, P-521 and TLS 1.2, as Safari does, and gives a clear error when a server insists on one of those. No resumption, client certificates or key updates.
- `sha256`, `hmac`, `hkdf`, `chacha20poly1305`, `x25519`: checked against the RFC vectors, hashlib and OpenSSL.
- `aesgcm`, `p256`: 838 Wycheproof cases and 6,000 random comparisons with OpenSSL, no mismatch. 445 more Wycheproof cases use sizes or key encodings that TLS 1.3 does not. All three ciphers with both groups fetch an identical 5 MB file from OpenSSL's server. They are written without secret-dependent branches or lookups; the compiled code was not inspected.
- `rsa`, `ecdsa`: 6,626 Wycheproof cases. The only two differences are PSS signatures with a 32-byte salt in a file for empty salts; TLS requires that salt.
- `x509`: 5,330 server cases of x509-limbo. The chain check alone accepts 48 that the suite refuses: 15 revoked or with broken CRLs, 2 that set a depth limit the client has no option for, and the rest break formal rules only. It refuses all valid chains with name constraints.
- `revocation`: the 22 x509-limbo cases with CRLs. It accepts 2 that the suite refuses, both formal: a list without its number, and a list that names another certificate twice. Signed answers (OCSP) have no such suite; they are covered by `test_certificates.sh` and unit tests.
- `hpack`: the RFC 7541 response examples and 43,875 header blocks from the public hpack-test-case corpus, none wrong. 3,267 more assume a table larger than the client allows.
- `http2`: unit tests with scripted and damaged frames, plus nine live cases against Node's server, one of them a 20 MB body that arrives identical.
- `tls`: key schedule checked against the RFC 8448 trace. Both hellos, the first and the one after a server asks for another key, match byte for byte what a reference client sends when it replays Safari, apart from the random parts. So does the HTTP/2 opening, headers and cookies included.
- `inflate`: 1,920 streams written by zlib, all unpacked right, and 60,000 damaged ones, where it disagrees with zlib on 2. zlib refuses those for a header field and an unused table; the unpacked data is intact.
- `brotli`: 2,668 streams written by the official encoder and 20,032 dictionary words, all right. Of 80,000 damaged streams it agrees with the official decoder on 79,745; the other 255 are whole streams followed by stray bytes, which it ignores.
- `cookies`, redirects: unit tests, and a local server that checks what comes back. An endless redirect stops after 20.

## Results (2026-12-18, Linux x86-64, client built by rustc)

`bench/compare.sh` takes turns between curl, curl without certificate checks (`-k`) and the client. 10 runs each, medians in ms, full data in `bench/checked.csv`, from before revocation checks. All 80 client requests succeeded. `bench/rustc.csv` is the same comparison from before the client checked certificates.

| site | tls curl | tls curl -k | tls client | total curl | total curl -k | total client |
|---|---|---|---|---|---|---|
| example.com | 21.1 | 13.6 | 15.9 | 45.1 | 37.4 | 39.7 |
| www.cloudflare.com | 20.0 | 13.1 | 13.9 | 97.2 | 87.6 | 92.3 |
| github.com | 42.3 | 41.4 | 41.5 | 313.6 | 311.7 | 312.1 |
| en.wikipedia.org | 40.4 | 38.1 | 40.1 | 338.0 | 334.5 | 337.5 |
| www.google.com | 19.5 | 3.9 | 4.2 | 57.8 | 42.7 | 43.3 |
| news.ycombinator.com | 177.7 | 179.0 | 176.6 | 716.5 | 712.5 | 701.9 |
| www.rust-lang.org | 19.6 | 6.9 | 8.6 | 26.8 | 13.9 | 15.0 |
| httpbin.org | 109.2 | 106.2 | 108.8 | 318.8 | 314.1 | 317.4 |

The client reads the authorities' file before it starts the clock, which curl does inside its handshake. For the Rattle build, see below.

### Cost of revocation checks

Same method, with the compiler build paused. Full data in `bench/revocation.csv`. "Kept" reuses evidence from an earlier run; "first time" starts with none. curl checks no revocation here.

| site | check, kept | check, first time | total curl | total client, kept | total client, first time |
|---|---|---|---|---|---|
| example.com | 3.5 | 43.7 | 43.4 | 43.1 | 83.0 |
| www.cloudflare.com | 2.1 | 8.0 | 96.6 | 96.7 | 99.0 |
| github.com | 2.1 | 53.7 | 312.6 | 314.4 | 368.3 |
| en.wikipedia.org | 5.4 | 84.1 | 339.0 | 337.7 | 413.9 |
| www.google.com | 3.1 | 9.1 | 56.5 | 45.5 | 53.5 |
| news.ycombinator.com | 5.4 | 88.2 | 704.1 | 714.5 | 795.6 |
| www.rust-lang.org | 6.3 | 99.0 | 26.3 | 21.6 | 114.6 |
| httpbin.org | 5.4 | 103.3 | 319.4 | 324.1 | 422.7 |

One of the 80 first-time runs failed: a server of Let's Encrypt accepted the connection and sent nothing. Asked again 120 times, it did so once more. The client now gives up after 5 s and retries once; these numbers are from before that change.

The largest list seen is 10 MB (DigiCert Global G2 TLS CA1, used by adidas, linkedin and instagram). Only instagram.com makes the client download it, because the other two staple an answer.

### HTTP/2

Medians of total time in ms, 10 runs each, compiler build paused, evidence kept. The HTTP/1.1 columns come from `bench/revocation.csv`, measured half an hour earlier; the HTTP/2 ones from `bench/http2.csv`, where curl offers HTTP/2 as well. All 160 client requests succeeded.

| site | curl, 1.1 | client, 1.1 | curl, 2 | client, 2 |
|---|---|---|---|---|
| example.com | 43.4 | 43.1 | 44.8 | 43.2 |
| www.cloudflare.com | 96.6 | 96.7 | 97.1 | 94.2 |
| github.com | 312.6 | 314.4 | 312.2 | 313.2 |
| en.wikipedia.org | 339.0 | 337.7 | 344.0 | 337.2 |
| www.google.com | 56.5 | 45.5 | 58.5 | 46.8 |
| news.ycombinator.com | 704.1 | 714.5 | 704.1 | 741.1 |
| www.rust-lang.org | 26.3 | 21.6 | 26.2 | 21.9 |
| httpbin.org | 319.4 | 324.1 | 319.6 | 323.0 |

A single request gains nothing from HTTP/2, whose advantage is many requests on one connection.

## Built by Rattle (2026-12-19)

Built at `-O3`: an 877 KB static binary. The bootstrap's stage 2 compiler, used for the tests below, takes 31 s on 16 cores; the finished one takes 1.3 s and writes the same bytes. All 91 unit tests and all 57 certificate cases pass, the latter three times in a row.

Medians in ms, 10 runs each, compiler build paused, evidence kept. The rustc build was measured right after (`bench/rattle.csv`, `bench/rattle-rustc.csv`).

| site | tls curl | tls rustc | tls Rattle | total curl | total rustc | total Rattle |
|---|---|---|---|---|---|---|
| example.com | 21.1 | 15.1 | 15.2 | 45.9 | 42.8 | 42.6 |
| www.cloudflare.com | 20.1 | 12.9 | 13.6 | 91.2 | 88.6 | 87.3 |
| github.com | 42.0 | 41.8 | 41.5 | 311.1 | 238.2 | 237.9 |
| en.wikipedia.org | 40.4 | 40.4 | 40.1 | 343.1 | 249.0 | 249.4 |
| www.google.com | 19.6 | 4.5 | 3.5 | 58.6 | 88.0 | 91.9 |
| news.ycombinator.com | 176.4 | 176.9 | 176.5 | 693.0 | 539.8 | 532.8 |
| rust-lang.org | 19.8 | 8.8 | 7.2 | 27.0 | 22.0 | 18.5 |
| httpbin.org | 109.5 | 109.2 | 109.1 | 320.3 | 324.3 | 323.8 |

One of the 160 Rattle requests failed: the authority's server for rust-lang.org took the connection and sent nothing, twice. Two of the 160 rustc requests failed because the network was unreachable.

Hard sites, two tries each:

- From the datacenter (`bench/hard-rattle.csv`): the same status as the reference client in every round, on all 18.
- From home (`bench/hard-rattle-home.csv`): 14 of 18, the same sites as the rustc build; glassdoor one time of two. The binary ran on an ARM Mac under QEMU 8.2 in a container. QEMU before 7.2 lacks AVX2 and stops at an illegal instruction.
- Either place: 15 of 18, because amazon.com gives its page to the datacenter address. adidas, g2 and etsy refuse both, with pages that demand JavaScript.

Being slow is itself noticed. The unoptimized build took about 0.9 s to finish the handshake under QEMU and 0.6 s more before asking. indeed.com refused it 5 times of 5 and served the rustc build 3 of 3 in the same minutes. The rustc build with the same pauses added was refused 3 of 3, and both builds send a first message of the same structure.

The slow build also showed a bug that the fast one hid: the client read the clock once, so evidence signed a second later looked like it came from the future.

## Hashes, HMAC, and HKDF, proved (2026-12-19)

`proved/` is a single Bazel workspace with three proved crates covering every hash and key-derivation primitive in TLS 1.3. `bazel build //...` accepts all three with no axiom (5.9 s incremental once `@rattle//library/std` is cached).

- **`proved/sha256` (`//sha256`):** proves that `digest` returns what FIPS 180-4 defines for every message shorter than 2^61 bytes, however it is split into `update` calls, plus bounds, overflow, no panic, and termination. `proofs/Vectors.antt` checks 3 NIST vectors by `refl`; `plant.sh` plants 17 bugs and rejects all 17.
- **`proved/sha512` (`//sha512`):** proves `digest_512` and `digest_384` against FIPS 180-4 for every message shorter than 2^125 bytes, plus bounds, overflow, no panic, and termination. All 96 round and initial constants match their prime-root definitions; `proofs/Vectors.antt` checks 4 NIST vectors (`""` and `"abc"` for both SHA-512 and SHA-384) by `refl`; `plant.sh` plants 19 bugs and rejects all 19.
- **`proved/kdf` (`//kdf`, depends on `//sha256` and `//sha512`):** proves `hash::Hash::{size, digest}`, `hmac::hmac` against RFC 2104 / RFC 4231, and `hkdf::{extract, expand}` against RFC 5869 across all three hashes (`Sha256`, `Sha384`, `Sha512`) for every valid input up to the RFC 5869 output bound (`<= 255 * HashLen`), with no panic and no `u8` counter or slice overflow. `proofs/Vectors.antt` checks 8 RFC 4231 / RFC 5869 vectors (including SHA-384, a >block-size key, and empty salt/info) by `refl`; `plant.sh` plants 17 bugs across `hash.rt`, `hmac.rt`, and `hkdf.rt` and rejects all 17.
- Each crate's `same.sh` strips Rattle contracts from `src/*.rt` and diffs against `client/src/*.rs` (zero diff on all five files: `sha256.rs`, `sha512.rs`, `hash.rs`, `hmac.rs`, `hkdf.rs`).

On the lab machine, with `proved/` copied to `~/proof/proved`:

```sh
bazel run //sha256:sha256.dev   # seconds once std is cached; no verdict
bazel run //sha512:sha512.dev
bazel run //kdf:kdf.dev
bazel build //...               # the full check across all proved crates
./sha256/plant.sh && ./sha512/plant.sh && ./kdf/plant.sh
./sha256/same.sh && ./sha512/same.sh && ./kdf/same.sh
```

Limits:

- The client still builds without proofs, from its own copy of the files in the Rust dialect. What is proved is the same text as plain Rattle, where each check the dialect makes at run time is a proof instead. No client executable has a verdict.
- `hash::digest`, `hmac::hmac`, and `hkdf::{extract, expand}` allocate `Vec`s, so they are proved `#[never_panics]` rather than allocation-free (OOM aborts per Rattle's `Vec` contract).
- Nothing is said about timing or about wiping secrets from memory.
- It trusts Rattle's front end and checker, and that each `specs/Lib.antt` matches the standard.

## Sites that judge the client (2026-12-18)

`bench/hard.sh WEBCLAW OUT` asks 18 sites with five clients, two rounds each, from the lab machine's datacenter address. "Dressed" means Chrome's headers on top of the client's own TLS. webclaw 0.7.11 also copies a browser's TLS and HTTP/2. This table is from before the client spoke HTTP/2, full data in `bench/hard.csv`. The client follows no redirects, so nike.com was also asked at its final address.

| site | client, dressed | webclaw | what decides |
|---|---|---|---|
| nike, walmart, leboncoin, crunchbase, linkedin, instagram | page | page | nothing about TLS; leboncoin wants browser headers |
| chatgpt | page | page 1 of 2 | curl dressed as Chrome is refused 4 of 4, over HTTP/1.1 and HTTP/2, yet gets the page under its own name |
| zalando, bestbuy | no answer | page | HTTP/2 and the TLS hello, see below |
| zillow | no handshake | page | it accepts neither ChaCha20 nor X25519, the only two the client offers |
| amazon | "continue shopping" page | page | claiming to be Chrome without its TLS: with honest headers, curl and the client both get the page, though gzipped without asking, which the client cannot unpack |
| ticketmaster, adidas, g2, indeed, etsy, reuters, glassdoor | refused | refused | see below |

The last seven were asked once more from a home connection, with the same two clients:

| site | client, dressed | webclaw | what decides |
|---|---|---|---|
| ticketmaster | page | page | the address |
| indeed | refused | page | the address, then the client |
| glassdoor | redirect, not followed | page | the address; the client is undecided |
| adidas, g2, etsy, reuters | refused | refused | unknown: neither the address nor copying a browser's TLS was enough |

### With HTTP/2

Same script, full data in `bench/hard-http2.csv`. HTTP/2 opened no new site. zalando and bestbuy refuse the client over HTTP/2 as well, though curl with the same headers gets in. Their reason is the TLS hello: taken in turns, three times each, curl as installed always gets the page, and the same curl limited to X25519 never does. Limiting it to TLS 1.3 fails too.

leboncoin, which served every dressed client in the first run, refused all of them in this one, webclaw included, so it probably turned on the address.

In this run the client, dressed, reaches 6 of 18 sites from the datacenter and webclaw 10.

### With AES-128-GCM and P-256

Same script, full data in `bench/hard-aes.csv`. zillow.com now serves its page, both times: the client reaches 7 sites and webclaw 10. zalando and bestbuy still refuse. What would close the gap:

- a hello that looks like a common client's, for zalando and bestbuy. curl limited to TLS 1.3 is refused too, so more ciphers alone may not be enough;
- a browser's whole fingerprint for indeed from a home connection, and for amazon with Chrome's headers.

The change costs no visible time (`bench/aes.csv`, with the previous build measured right after it): handshakes differ by at most 0.5 ms. On an M4 Pro the cipher runs at 144 MB/s against 318 for ChaCha20, which is why ChaCha20 stays first in the offer, and the extra key takes 0.11 ms.

### As Safari 18.4

Same script, full data in `bench/hard-safari.csv`. The "reference" rows are another client that replays Safari 18.4, asked right after. The webclaw rows were collected some minutes later, because the first pass pointed at a wrong path. A page counts when its content is the site's own, whatever the status says.

From the datacenter the client reaches 9 of 18 sites both times, up from 7, and reuters one time of two. webclaw reaches 9 as well: it gets zillow and not crunchbase, which by then was limiting the address.

| site | before | now |
|---|---|---|
| zalando, bestbuy | refused | page |
| amazon | "continue shopping" page | page |
| reuters | refused | page 1 of 2; the reference also 1 of 2 |
| zillow | page | refused; the reference too, though curl with Chrome's headers gets in |
| ticketmaster, adidas, g2, indeed, etsy, leboncoin, glassdoor | refused | refused; the reference too |

The client and the reference got the same result everywhere but crunchbase (the reference was rate limited) and reuters (each got in once). So what is refused now is refused to this Safari at this address, and the missing brotli made no visible difference to access.

From the home connection, one request each, the client also gets the pages of ticketmaster, reuters, leboncoin and zillow. glassdoor and indeed redirect it, which it does not follow; webclaw does, and gets both pages. adidas and amazon answer with a challenge page despite a status of 200 and 202, to webclaw as well. g2 and etsy refuse both.

### What the fingerprint costs

Medians of total time in ms, 10 runs each, compiler build paused, evidence kept, the previous version measured right after (`bench/safari.csv`, `bench/safari-before.csv`). All 160 requests of the new version succeeded.

| site | curl | client before | client as Safari |
|---|---|---|---|
| example.com | 45.1 | 42.8 | 44.9 |
| www.cloudflare.com | 94.1 | 97.0 | 188.0 |
| github.com | 312.7 | 313.6 | 237.3 |
| en.wikipedia.org | 341.9 | 339.0 | 249.6 |
| www.google.com | 56.9 | 46.4 | 87.4 |
| news.ycombinator.com | 703.5 | 709.8 | 556.6 |
| www.rust-lang.org | 26.5 | 22.1 | 22.7 |
| httpbin.org | 317.6 | 323.1 | 323.8 |

Asking for gzip makes large pages on distant servers faster. Two sites got slower. google.com sends this client a page twice the size. cloudflare.com compresses to gzip while it answers: curl asking for gzip takes as long, about 175 ms, while the reference, which accepts brotli, gets a smaller copy in 78. A brotli decoder would win that back and remove the last known difference from Safari.

On an M4 Pro, AES-128-GCM runs at 201 MB/s, AES-256-GCM at 157 and ChaCha20-Poly1305 at 327. Servers now mostly pick AES, as they do for Safari.

A half disguise can be worse than none: amazon and chatgpt served clients that gave their own name and turned away the same curl dressed as Chrome.

### With redirects, cookies and brotli (2026-12-19)

From the datacenter, two rounds, full data in `bench/hard-brotli.csv`. Each client got the same verdict in both rounds, and the client matched the reference on all 18 sites.

| result for the client | sites |
|---|---|
| page (9) | chatgpt, amazon, bestbuy, instagram, linkedin, nike, reuters, walmart, zalando |
| rate limited, curl too (1) | crunchbase |
| refused (8) | adidas, etsy, g2, glassdoor, indeed, leboncoin, ticketmaster, zillow |

webclaw gets 9 as well: zillow, where the client is refused, but not reuters.

From the home connection, two tries each, the client gets 14 of 18. indeed and glassdoor are new, thanks to redirects and cookies; glassdoor worked one time of two. Closed there:

| site | answer |
|---|---|
| amazon | 200 or 202 with a page that is only a JavaScript challenge |
| adidas | 200 with a page that is only a JavaScript challenge |
| g2, etsy | 403 with a page that asks for JavaScript |

Ten browser fingerprints were tried on those four from home and none got a page. They want JavaScript run in a browser, which this client does not do.

Medians of total time in ms, 10 runs each, compiler build paused, evidence kept (`bench/brotli.csv`, `bench/brotli-before.csv`). All 160 client requests with kept evidence, 80 per version, succeeded.

| site | curl | client before | client with brotli |
|---|---|---|---|
| example.com | 44.4 | 43.4 | 41.8 |
| www.cloudflare.com | 101.2 | 181.4 | 91.2 |
| github.com | 312.2 | 238.1 | 238.1 |
| en.wikipedia.org | 341.5 | 250.5 | 249.0 |
| www.google.com | 56.8 | 92.3 | 90.8 |
| news.ycombinator.com | 705.3 | 537.3 | 540.3 |
| rust-lang.org | 26.7 | 21.9 | 22.4 |
| httpbin.org | 319.3 | 327.3 | 327.0 |

Brotli halves cloudflare.com and changes nothing else. curl asks for no compression, so part of the lead on large pages is smaller downloads, not a faster client. google.com is still slower because it sends Safari a page twice the size.

One or two requests per site show what happened that evening, not a success rate.
