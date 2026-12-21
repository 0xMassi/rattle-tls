# rattle-tls

> **Experimental research project.** This is a from-scratch TLS 1.3 + HTTP/2 client and a set of formally verified cryptographic primitives written in [Rattle](https://github.com/anthropics/rattle). It has **not** been security-audited, has known certificate/validation gaps listed below, and is **not intended for production use**.

Started as an experiment for **webclaw**: can [Rattle](https://github.com/anthropics/rattle) carry a full fetch path (TCP + TLS 1.3 + HTTP/2 + browser wire emulation) with zero FFI, and what does it cost in latency?

**Answer (2026-12-19): yes, and nothing measurable.** The client, TLS included, builds with Rattle without a source change, fetches real sites as fast as the rustc build, matches Chrome 158 byte-for-byte on the wire, and opens the same 15 of 18 hard sites. See [Built by Rattle](#built-by-rattle-2026-12-19). Proved so far: [SHA-256, SHA-384/512, HMAC, and HKDF](#hashes-hmac-and-hkdf-proved-2026-12-19).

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

## Build environment

- Rattle builds and Linux benchmarks were run on a 16-vCPU x86-64 Linux VM (64 GB RAM, Ubuntu 24.04).
- Bootstrapping Rattle from source finished after 3 h 20 min (stages 4 and 5 equal).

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

It also refuses revoked certificates. For each certificate below the root it takes the first usable evidence: the answer the server staples (OCSP), the authority's list (CRL), then a direct question to the authority (OCSP). With no usable evidence it refuses the site, except for certificates that live at most seven days and name no source. Evidence is kept for an hour in `~/.cache/rattle-tls`, and its signature is checked again on every use.

**It is still an experiment, with known gaps:** no Certificate Transparency, and no public suffix list. It refuses chains with name constraints, and sites named by IP address.

- Sends what Chrome 158 on macOS sends: the TLS hello, the records, the HTTP/2 opening and the headers, over HTTP/1.1 too. `client --safari URL` sends what Safari 18.4 sends instead; there the spelling and order of the HTTP/1.1 headers were not compared with a real Safari.
- Speaks HTTP/2 when the server picks it, otherwise HTTP/1.1. One request per connection, no pushes. Unpacks gzip, deflate, brotli and zstd bodies.
- Follows up to 20 redirects and prints one line per request. Cookies go back only to the site that set them and are forgotten when the run ends. It runs no JavaScript.
- Works with TLS 1.3 only, with X25519MLKEM768 (Chrome only), X25519 or P-256 and AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305, and certificates compressed with brotli (Chrome) or zlib (Safari). It also offers what the browser offers and it cannot do (P-384, TLS 1.2, ML-DSA signatures, and P-521 as Safari), and gives a clear error when a server insists on one of those. No resumption, client certificates or key updates.
- `mlkem`, `sha3`: ML-KEM-768 gives OpenSSL 3.6.5's shared secret for a key made from a fixed seed, and OpenSSL's rejection secret for a damaged ciphertext; SHA-3 and SHAKE match hashlib. The division it needs is checked against `/` for every input up to 2^25. Written without secret-dependent branches, lookups or divisions; the compiled code was not inspected.
- `zstd`: 1,973 of 2,004 streams written by zstd 1.5.7 (levels -5 to 22, with and without checksum, flushed blocks) unpack right; the other 31 use a window above 8 MB, which the client refuses as Chrome does. Of 30,000 damaged streams it never accepts one the reference refuses, and it refuses 401 the reference accepts: 221 whose literals do not use up their bit stream, 173 with a window above 8 MB and 7 with an empty compressed block.
- `sha256`, `hmac`, `hkdf`, `chacha20poly1305`, `x25519`: checked against the RFC vectors, hashlib and OpenSSL.
- `aesgcm`, `p256`: 838 Wycheproof cases and 6,000 random comparisons with OpenSSL, no mismatch. 445 more Wycheproof cases use sizes or key encodings that TLS 1.3 does not. All three ciphers with both groups fetch an identical 5 MB file from OpenSSL's server. They are written without secret-dependent branches or lookups; the compiled code was not inspected.
- `rsa`, `ecdsa`: 6,626 Wycheproof cases. The only two differences are PSS signatures with a 32-byte salt in a file for empty salts; TLS requires that salt.
- `x509`: 5,330 server cases of x509-limbo. The chain check alone accepts 48 that the suite refuses: 15 revoked or with broken CRLs, 2 that set a depth limit the client has no option for, and the rest break formal rules only. It refuses all valid chains with name constraints.
- `revocation`: the 22 x509-limbo cases with CRLs. It accepts 2 that the suite refuses, both formal: a list without its number, and a list that names another certificate twice. Signed answers (OCSP) have no such suite; they are covered by `test_certificates.sh` and unit tests.
- `hpack`: the RFC 7541 response examples and 43,875 header blocks from the public hpack-test-case corpus, none wrong. 3,267 more assumed a table larger than the 4,096 bytes the client allowed then; it now allows the 65,536 that Chrome announces, and the corpus was not run again.
- `http2`: unit tests with scripted and damaged frames, plus nine live cases against Node's server, one of them a 20 MB body that arrives identical.
- `tls` as Chrome: see "As Chrome 158" below. The unit tests hold a recorded Chrome hello and its retry, and the recorded requests.
- `tls`: key schedule checked against the RFC 8448 trace. As Safari, both hellos, the first and the one after a server asks for another key, match byte for byte what a reference client sends when it replays Safari, apart from the random parts. So does the HTTP/2 opening, headers and cookies included.
- `inflate`: 1,920 streams written by zlib, all unpacked right, and 60,000 damaged ones, where it disagrees with zlib on 2. zlib refuses those for a header field and an unused table; the unpacked data is intact.
- `brotli`: 2,668 streams written by the official encoder and 20,032 dictionary words, all right. Of 80,000 damaged streams it agrees with the official decoder on 79,745; the other 255 are whole streams followed by stray bytes, which it ignores.
- `cookies`, redirects: unit tests, and a local server that checks what comes back. An endless redirect stops after 20.

## As Chrome 158 (2026-12-19, home connection, client built by rustc)

The reference is Google Chrome 158.0.8127.108 on this Mac, recorded by `bench/chrome/capture.sh`: a relay keeps every byte on the wire and a local TLS server keeps the request after decryption. The same script then records the client. `bench/chrome/compare.py bench/chrome/chrome-158 FOLDER` compares the two:

| case | request after decryption | hello | records |
|---|---|---|---|
| plain HTTP/2 | same bytes | same | same sizes and order |
| server asks for another key (P-256) | same bytes | both hellos same | same |
| redirect with cookies, HTTP/2 | same bytes, both requests | same | same |
| redirect with cookies, HTTP/1.1 | same bytes, both requests | same | same |
| three requests to one site, HTTP/2 | same bytes, one connection | same | same |
| three requests to one site, HTTP/1.1 | same bytes, one connection | same | same |
| server raises its header table to 65,536 | same bytes | same | same |
| server sets its header table to 0 | same bytes | same | same |
| server closes after answering, HTTP/2 | same bytes, both connections | both same, the second resumed | same |
| server closes after answering, HTTP/1.1 | same bytes, both connections | both same, the second resumed | same |
| 20 MB download, HTTP/2 | same bytes, all nine read reports included | same | not kept (39 MB) |

"Same hello" means equal once the extensions are sorted and the random parts are left out: Chrome shuffles its extensions and picks new GREASE values, keys and padding for every connection. Over 400 hellos the client's shuffle put each extension first between 17 and 34 times (24 expected), used all 16 GREASE values, and spread the four padding lengths 96, 103, 107 and 94 times. The same comparison run on the Safari profile fails all 32 checks, so the check can fail.

What it took: the hybrid post-quantum key exchange X25519MLKEM768 with a second X25519 key, as Chrome uses two; certificates compressed with brotli; Chrome's extension for HTTP/2 settings inside the handshake (the client answers it the way Chrome does, in one record with its Finished); the two records of Chrome's HTTP/2 opening sent in one write; cookies as separate HTTP/2 headers; the header order Chrome uses after a redirect, which differs from the first request; and zstd, which Chrome accepts.

tls.peet.ws, asked by both, gives the client and Chrome the same JA4 (`t13d1517h2_8daaf6152771_cb7bf5808d99`), the same peetprint and the same HTTP/2 fingerprint (`1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`). JA3 differs between any two Chrome connections, since it depends on the shuffled order.

### Later in a connection

A browser that follows a redirect to the same site does not start over, and neither does the client now. Each line was first recorded from Chrome, then matched:

- **One connection for the whole visit.** A redirect to the same host and port goes out on the connection already open, over HTTP/2 as stream 3, 5 and so on, over HTTP/1.1 as the next request. httpbingo.org/redirect/3 takes one handshake for its four requests.
- **Later HTTP/2 requests are short.** HTTP/2 keeps a table of headers already sent, and a later request points at table entries where it can. Chrome's second request is 48 bytes where the first was 470, and the client's is the same 48 bytes. When the server changes the table size, Chrome announces the new size at the start of its next request, and so does the client (`3fe1ff03` for 65,536, `20` for 0).
- **A redirect that has not finished is cancelled.** If the redirect's stream is still open when its headers arrive, Chrome sends RST_STREAM with code CANCEL just before the next request. The client does the same, and no longer reads the rest of a redirect's body over HTTP/2.
- **A closed connection is noticed before it is used.** If the server closed while the client was busy, the client opens a new connection without first sending into the old one. It waits 2 ms for the close to arrive.
- **Sessions resume.** The session tickets a server sends are kept. A new connection to the same host and port offers the newest one in a `pre_shared_key` extension, placed last as Chrome places it, and the server may then skip its certificate. OpenSSL 3.6.5 and 3.0.13 both accepted the client's offer. A ticket is used once.
- **Read reports.** Over HTTP/2 a client tells the server how much it has read, for the connection and for each stream. On a 20 MB download from the local server, the client sends the same nine reports as Chrome 158, values and order, in three runs out of three on the Mac (`bench/chrome/large-158.txt`).

The reports follow from how Chrome reads, taken from the Chromium source and then checked against recordings:

- Chrome reads 8,192 decrypted bytes at a time. A read ends early when the bytes fetched from the socket (up to 17,408 at a time) run out at the end of a record, or when a record is only partly there and the socket is empty.
- Each read's share of a DATA frame waits in a queue. The page loader takes 65,536 bytes from it at a time, less at the end of its 2 MB buffer. It takes them when the queue holds that much and the read loop pauses (the socket is empty, or more than 32,768 bytes were read in one go), or when nothing new has arrived for 1 ms.
- Bytes count as read when the loader takes them. Within one take, the piece cut from a read counts first and the whole reads after it count last to first.
- A report goes out once more than half the window is unreported (7,864,320 for the connection, 3,145,728 for a stream), or 5 s after the previous one.

So the reports depend on how the bytes arrive. With 8,183-byte frames and a pause between bursts, the client and Chrome 159 on the lab machine (Linux) sent the same nine reports in three runs each. Without the pause on that machine, Chrome sent a different list in each of six runs and the client's lists were none of them: the values differ by a few thousand bytes at most, and every one is a legal report. Chrome's own network log there shows the same reads and the same order as the client's trace; what differs is when the socket runs empty.

**Still different from Chrome:**

- Chrome opens spare connections. Each recording has one or two that finish the handshake and carry no request. The client opens none. In the HTTP/1.1 case where the server closes, Chrome used its spare connection in one run and resumed in the other; the client always resumes, and the reference is the run where Chrome resumed.
- Chrome sometimes cancels a redirect's stream that had already ended: 5 of 8 redirects in three recordings. The client never does. The server used for the recordings leaves the stream open, where both always cancel.
- A ticket that allows early data is not kept, so no resumption happens on servers that offer it. Chrome would resume there and add an `early_data` extension. No recording of that exists here.
- The first request never reflects the server's settings. A server that sends its settings before the client's first request would get a table-size line from Chrome in that first request, if Chrome reads them in time. Not recorded.
- Connections are kept for one host and port. Chrome also reuses an HTTP/2 connection for another host with the same certificate and address.
- The Safari profile still opens one connection per request and never resumes.
- Read reports match Chrome only when the bytes arrive the same way (see above). Padding in DATA frames is counted when it is read, not when the frame arrives as Chrome does; no server here sent padding. The 5 s rule comes from the source and was seen once in Chrome (a connection report of 6,065,000 on a slow run), never recorded for the client.
- TCP itself comes from the operating system. The language header is `en-US,en;q=0.9`, set in the recording with `--accept-lang`.

### Sites that judge the client, as Chrome

`bench/profiles.sh` asks the 18 sites twice with each profile (`bench/profiles-home.csv`). `bench/chrome/first.mjs` asks them with the real Chrome, JavaScript switched off, so that the first answer stays visible (`bench/chrome-first-home.csv`).

| site | client as Chrome | real Chrome, no JavaScript | client as Safari |
|---|---|---|---|
| chatgpt, bestbuy, crunchbase, indeed, instagram, leboncoin, linkedin, nike, ticketmaster, walmart, zalando, zillow | page | page | page |
| glassdoor | 403, "Just a moment..." | 403, "Just a moment..." | page |
| reuters | 401 | 401, then the page on the second visit with the cookie of the first | page |
| adidas | 200, challenge only | 200, challenge only | 200, challenge only |
| amazon | 202, challenge only | 202, challenge only | 202, challenge only |
| etsy, g2 | 403 | 403 | 403 |

As Chrome the client gets 12 of 18, and the real Chrome without JavaScript gets the same 12 on its first visit, with answers of the same size. Safari gets 14: glassdoor and reuters ask Chrome for a JavaScript check that they do not ask of Safari. So matching Chrome did not open more sites. The six that stay closed are closed to Chrome itself until it runs their JavaScript, which this client does not do.

### What the Chrome profile costs

Medians in ms over 10 runs per site and profile, all 160 requests answered 200 (`bench/profiles-speed.csv`). The larger hello and the extra key exchange are not visible in the handshake. google.com answers Chrome later than Safari: the real Chrome also waited 206 ms for the first byte on its first visit (one measurement).

| site | handshake as Chrome | as Safari | total as Chrome | as Safari |
|---|---|---|---|---|
| example.com | 22.6 | 22.4 | 65.6 | 69.7 |
| www.cloudflare.com | 20.1 | 18.8 | 122.9 | 115.8 |
| github.com | 44.0 | 43.9 | 226.2 | 231.0 |
| en.wikipedia.org | 33.3 | 31.0 | 173.2 | 172.6 |
| www.google.com | 36.4 | 37.8 | 340.4 | 207.7 |
| news.ycombinator.com | 205.0 | 207.6 | 600.1 | 607.8 |
| rust-lang.org | 22.2 | 22.5 | 67.8 | 65.2 |
| httpbin.org | 122.5 | 123.1 | 357.4 | 362.6 |

### Built by Rattle

The runs above use the rustc build on the Mac. On the lab machine, `client/build.sh OUT -O3` builds the same source with Rattle in 1.3 s, with no change for Rattle:

- `client/unit.sh`: 105 tests, 104 return and the one that should panic does.
- `client/test_certificates.sh`: 57 of 57.
- `bench/chrome/compare.py` against the recorded Chrome: 32 of 33 checks the same, the resumed connection included. The one that differs is the 20 MB download, whose reports depend on the machine: the reference is Chrome on the Mac, and the rustc build sends the same lists as the Rattle build there. The local server there is OpenSSL 3.0.13, which takes the plain X25519 key; the Mac run, with OpenSSL 3.6.5, takes the hybrid one.
- tls.peet.ws: the same JA4, peetprint and HTTP/2 fingerprint as Chrome.
- The 8 baseline sites, facebook.com (zstd) and google.com (settings extension, hybrid key) answer 200. httpbingo.org/redirect/3 is followed on one connection, and a 10 MB file from proof.ovh.net arrives whole.

From the datacenter with that build, two rounds, same verdict in both (`bench/profiles-rattle.csv`): as Chrome it gets 10 of the 18 sites, as Safari 9.

| site | as Chrome | as Safari |
|---|---|---|
| chatgpt, bestbuy, crunchbase, instagram, leboncoin, linkedin, nike, walmart, zalando | page | page |
| zillow | page | 403 |
| amazon | 200 with a 3,781-byte page that is not the shop | the same |
| adidas, etsy, g2, glassdoor, indeed, reuters, ticketmaster | refused | refused |

From home with the same binary, two rounds, same verdict in both (`bench/profiles-rattle-home.csv`). It ran on the ARM Mac mini under QEMU 8.2.2 in a container. As Chrome it gets 11 of 18, as Safari 13:

| site | as Chrome | as Safari |
|---|---|---|
| chatgpt, bestbuy, crunchbase, instagram, leboncoin, linkedin, nike, ticketmaster, walmart, zalando, zillow | page | page |
| glassdoor | 403 | page |
| reuters | 401 | page |
| indeed | 403, "Security Check" | 403, "Security Check" |
| adidas | 200, challenge only | 200, challenge only |
| amazon | 202, challenge only | 202, challenge only |
| etsy, g2 | 403 | 403 |

That is the rustc table above with indeed lost for both profiles. indeed refused the emulated build before, when it was slow (see "Built by Rattle" below); whether speed is the reason again was not tested.

### The six closed sites, with a browser that runs their JavaScript

The six sites closed to the Chrome profile were asked again from home with webclaw built with `--features browser`, which loads the page in a local Chrome. Two rounds each (`bench/render-home.csv`).

| site | `--browser-profile DIR` | `--solve` |
|---|---|---|
| amazon | page both rounds (62 and 469 words) | not run |
| reuters | nothing, then the page on the second visit (2,144 words) | not run |
| adidas | no readable content | page both rounds (881 words) |
| etsy, g2 | 403 | 403 |
| glassdoor | 403 | challenge still shown after 69 s |

Three of the six open once their JavaScript runs: amazon, reuters on its second visit, and adidas. etsy, g2 and glassdoor stay closed to a local Chrome driven by a program. `--render always` alone does not help here: webclaw skips rendering when the plain fetch is refused, so the browser has to load the page itself (`--browser-profile`).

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

## License

MIT — see [LICENSE](LICENSE).
