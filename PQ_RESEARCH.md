# Post-Quantum Hybrid Noise: Design Rationale

This document explains why and how this fork of flynn/noise implements hybrid
post-quantum handshake support.

## Goal

Provide hybrid post-quantum security for Nebula's Noise-based tunnel
establishment by combining classical X25519 DH with [ML-KEM-768][fips-203],
such that an attacker must break both algorithms to compromise a session.

## Approach chosen: DH + KEM side by side in hybrid patterns

We run X25519 DH and ML-KEM-768 as independent operations within the same
handshake, combining their shared secrets via Noise's existing `MixKey`/HKDF.
This is the same approach used by [OpenSSH][openssh-pq] and
[TLS 1.3][tls-hybrid]: classical DH and post-quantum KEM operate
independently, and the protocol's KDF combines their outputs.

Handshake patterns say explicitly which keys have an ML-KEM part. Two tokens
join Noise's `e` and `s`: `ehybrid` sends an ephemeral X25519 key and an
ephemeral ML-KEM key, `shybrid` a static X25519 key and a static ML-KEM key.
Plain `e` and `s` stay X25519-only (see [Handshake patterns](#handshake-patterns)).
Classical DH tokens (`ee`, `es`, `se`) operate on the X25519 keys. KEM tokens
(`ekem`, `skem`) encapsulate to the ML-KEM keys from the peer's `ehybrid` and
`shybrid`. Both mix shared secrets into the same chaining key, six in all
(3 DH + 3 KEM). A passive attacker must recover every one of them to read the
traffic. Impersonating one side takes breaking both of that side's static
keys: its X25519 key, for `es` or `se`, and its ML-KEM key, for the `skem`
sealed to it.

### Security argument

No single paper proves this hybrid construction end-to-end. Our security
argument is composed:

1. **Classical Noise** ([noiseprotocol.org][noise-spec]) — DH tokens (`ee`,
   `es`, `se`) in our patterns are standard Noise operations. Their security
   properties (forward secrecy, authentication) are well-established.

2. **[KEM Combiners][kem-combiners]** (Giacon, Heuer, Poettering, PKC 2018) —
   proves that combining independent key agreements is secure if at least one
   component is [IND-CCA][ind-cca] secure. Since DH and KEM shared secrets are
   mixed into the same chaining key via HKDF, the combined key is secure if
   either X25519 or ML-KEM is unbroken.

3. **[PQNoise][pqnoise]** (Angel et al., ACM CCS 2022) — proves that KEM
   tokens (`ekem`/`skem`) are secure for any KEM in the [fACCE model][pqnoise-facce].
   The paper is about post-quantum Noise, not hybrid patterns specifically.

The composed argument: classical Noise proofs cover the DH operations, PQNoise
proofs cover the KEM operations, and the KEM Combiners result guarantees that
mixing both into the same chaining key can only strengthen the protocol. This
is not a single end-to-end proof, but each component is independently
published and peer-reviewed.

### Deployed precedent

This is the same fundamental approach used by major protocols adopting hybrid
PQ today:

- **[OpenSSH 10.0][openssh-pq]** uses `mlkem768x25519-sha256` as its
  [default key exchange][openssh-default]. X25519 DH and ML-KEM run
  independently; shared secrets are concatenated and fed into SSH's KDF per
  [draft-ietf-sshm-mlkem-hybrid-kex][ssh-kex] (rev 10, in RFC Editor Queue).

- **[TLS 1.3][tls-hybrid]** defines `X25519MLKEM768` in
  [draft-ietf-tls-ecdhe-mlkem][tls-hybrid] (rev 04, Standards Track, in RFC
  Editor Queue). X25519 ECDHE and ML-KEM run independently; shared secrets
  are concatenated and processed through TLS 1.3's HKDF.

- **[WireGuard + Rosenpass][rosenpass]** runs a separate PQ key exchange in
  parallel and injects the result into WireGuard's
  [pre-shared key slot][rosenpass-how]. Different architecture, same goal.

### How shared secrets combine

Each DH and KEM operation produces a shared secret that is mixed into Noise's
chaining key. The chaining key is already bound to the protocol name
(`Noise_XXhybrid_25519+MLKEM768_...`) and the full handshake transcript via
`MixHash`. Domain separation is provided by the protocol's KDF, matching the
[SSH][ssh-kex] and [TLS][tls-hybrid] approach.

The two KEM tokens handle their shared secrets differently, following the
[PQNoise paper][pqnoise] (Algorithm 1) and the [Clatter][clatter]
implementation:

- **`ekem`**: ciphertext is sent in cleartext and bound to the transcript via
  `MixHash(ct)`. The shared secret is mixed via `MixKey(ss)`.
- **`skem`**: ciphertext is encrypted via `EncryptAndHash(ct)` (when a key
  exists). The shared secret is mixed via `MixKeyAndHash(ss)`, which provides
  additional transcript binding by mixing into both the chaining key and the
  handshake hash. This follows the [Clatter][clatter] implementation which
  strengthens the paper's `ck.in()` with `MixKeyAndHash`.

Note: the [IETF composite KEM draft][ietf-composite-kem]
(draft-ietf-lamps-pq-composite-kem) defines a more complex combiner for
`id-MLKEM768-X25519` that includes ciphertext and public key in the hash.
That draft is designed for X.509 certificate-level KEM operations where
protocol-level domain separation may not exist. It is more relevant to
Nebula's *certificate format* than to the handshake. SSH and TLS — which, like
Noise, are protocol-level key exchanges with their own KDFs — do not use that
combiner.

## Handshake patterns

Hybrid patterns use two tokens in addition to Noise's and PQNoise's. With
X25519 and ML-KEM-768:

- **`ehybrid`** is a fresh ephemeral key, `{x25519 [32 B], mlkem [1,184 B]}`,
  sent in cleartext (1,216 B). Each part is `MixHash`ed separately and, in PSK
  handshakes, `MixKey`ed, as Noise does for the key in `e`. DH tokens use the
  X25519 part; the peer's `ekem` encapsulates to the ML-KEM part.
- **`shybrid`** is a static key, `{x25519 [32 B], mlkem [1,184 B]}`, sent as
  one `EncryptAndHash` block: 1,216 B in cleartext before a key is set,
  1,232 B (one 16 B tag) after. DH tokens use the X25519 part; the peer's
  `skem` encapsulates to the ML-KEM part. As a pre-message, it hashes the
  X25519 key, then the ML-KEM key.

Plain `e` and `s` carry only an X25519 key (32 B, or 48 B for an encrypted
`s`), in hybrid handshakes as in classical ones. Every `ekem` must follow an
`ehybrid` from the peer in an earlier message. Every `skem` must follow a
`shybrid` from the peer, in an earlier message or as a pre-message.
`NewHandshakeState` rejects patterns that break this, `ehybrid` pre-messages
(`Config` has no field for one), and a side that sends more than one static
(`s` or `shybrid`) or ephemeral (`e` or `ehybrid`) key. It also checks the
lengths of the static keys a `shybrid` needs, that a side opening an `skem`
has its ML-KEM private key, and that `PeerStaticKEM` is set only next to a
`shybrid` pre-message from the peer. An `ehybrid` or `shybrid` whose ML-KEM
key no token uses is allowed, only wasteful.

KEM tokens are ordered before DH tokens within each message, following [PQNoise
convention][pqnoise-asymmetry]. This ensures KEM-derived keys protect
subsequent DH operations and encrypted tokens as an additional layer.

### The responder's `e`

A DH exchange needs a public key from both sides, so the responder sends `e`
for `ee` and `se`. A KEM exchange needs a public key from one side only: the
responder takes part through `ekem`, whose ciphertext carries its fresh
randomness. That is why PQNoise patterns have no responder `e` at all. Merging
a classical pattern with a PQNoise one, as [Clatter][clatter] does, gives the
responder's `e` a KEM half that no token ever encapsulates to.

So only the initiator sends `ehybrid`; the responder sends a plain `e`, a
32 B X25519 key. Its `ekem` has already completed the ephemeral KEM exchange,
and a second one would add nothing: the `ekem` secret is lost only if the
initiator's ephemeral private key or the responder's encapsulation randomness
is, and a second `ekem` in the other direction is lost in exactly the same
cases. A responder `ehybrid` would cost one ML-KEM public key (1,184 B) in the
responder's first message and one KEM key generation on the responder, for
nothing.

[Noise HFS][noise-hfs] (`e1`/`ekem1`) and the hybrid Noise-C patterns of
[Renckens et al.][secitc] (`eh`/`ekemh`) likewise never send a responder KEM
ephemeral. [Clatter][clatter] keeps composite `e` and `s` tokens and decides
which `e` carries an ML-KEM key with an order rule: since [PR #28][clatter-28]
(see [issue #27][clatter-27]), an `e` written after an `ekem` in the same
message carries only its DH key. We spell the choice out in the pattern
instead, with `ehybrid` and `shybrid`, so a pattern shows exactly what is on
the wire and `e` and `s` mean what they mean in classical Noise.

### Hybrid IX (3 messages)

Classical IX is 2 messages. The extra message provides full mutual PQ
authentication via `skem` in both directions. The initiator sends both
ephemeral and static keys in message 1 (no identity hiding).

    -> ehybrid, shybrid
    <- ekem, skem, e, ee, se, shybrid, es
    -> skem

Security properties:

| Property                 | Classical (DH) | Post-quantum (KEM)  |
|--------------------------|----------------|---------------------|
| Forward secrecy          | `ee` (msg 2)   | `ekem` (msg 2)      |
| Responder authentication | `es` (msg 2)   | `skem` (msg 3)      |
| Initiator authentication | `se` (msg 2)   | `skem` (msg 2)      |

A KEM key is proven only when its owner sends something encrypted under a
secret sealed to it. The initiator's ML-KEM key is proven by msg 3. The
responder's is proven only by the first transport message the responder
sends, and the initiator completes the handshake before that. Until then, an
attacker who broke only the responder's X25519 key can make the initiator
accept msg 2, though it cannot derive the session keys or read anything sent
after it. An application should treat the responder as post-quantum
authenticated only once a transport message from it decrypts. Classical IX
has the mirror image: the responder completes before the initiator has proven
its static key, which the initiator's first transport message does.

### Hybrid XX (4 messages)

Classical XX is 3 messages. The extra message provides full mutual PQ
authentication. The initiator's static key is not sent until message 3,
providing initiator identity hiding.

    -> ehybrid
    <- ekem, e, ee, shybrid, es
    -> skem, shybrid, se
    <- skem

Security properties:

| Property                 | Classical (DH) | Post-quantum (KEM)  |
|--------------------------|----------------|---------------------|
| Forward secrecy          | `ee` (msg 2)   | `ekem` (msg 2)      |
| Responder authentication | `es` (msg 2)   | `skem` (msg 3)      |
| Initiator authentication | `se` (msg 3)   | `skem` (msg 4)      |

The responder's ML-KEM key is proven by msg 4. The initiator's is proven
only by the initiator's first transport message, so here it is the responder
that completes before the peer's ML-KEM key is confirmed.

### Why not 3-message hybrid XX?

A 3-message hybrid XX is possible by dropping the final `skem`, after which
nothing encapsulates to the initiator's ML-KEM key and its static key can be a
plain `s`:

    -> ehybrid
    <- ekem, e, ee, shybrid, es
    -> skem, s, se

This provides PQ authentication of the responder but NOT the initiator. The
initiator's identity is bound only by classical `se`. If a quantum computer
breaks X25519, an attacker could impersonate the initiator (though not the
responder, and past sessions remain confidential due to `ekem`). We chose the
4-message pattern for full mutual PQ authentication.

## Why this approach

We evaluated three options:

### Option 1: Pure PQNoise (ML-KEM only, no hybrid)

Use the [PQNoise paper's][pqnoise] translation recipe to convert Noise
patterns to PQNoise, with ML-KEM-768 as the sole KEM. No X25519 involved.

- Directly [proven][pqnoise] by the PQNoise paper (fACCE model)
- Post-quantum secure, but NOT hybrid: if ML-KEM is broken (it is relatively
  new compared to ECDH), there is no classical fallback

### Option 2: Composite DHKEM ("poor man's hybrid")

Wrap X25519 in a [DHKEM construction][dhkem] (generate fresh ephemeral, ECDH,
send ephemeral as "ciphertext") and combine with ML-KEM into a single
composite KEM. Use PQNoise patterns with this composite KEM.

- Hybrid: an attacker must break both X25519 and ML-KEM
- Each KEM operation generates a redundant X25519 ephemeral key even though
  the handshake already has X25519 keys from `e`/`s` tokens
- PQNoise patterns omit the responder's `e` token, so the DHKEM ephemeral
  serves as the responder's X25519 key — this is functionally equivalent
  to option 3 but hidden inside the KEM abstraction

### Option 3: DH + KEM side by side — chosen

Run X25519 DH and ML-KEM as independent operations in the same pattern.
Both sides send an ephemeral key: the initiator's `ehybrid` carries an X25519
and an ML-KEM key, the responder's plain `e` only an X25519 key. Static keys
are `shybrid`, X25519 and ML-KEM. DH tokens use the X25519 keys; KEM tokens
use the ML-KEM keys.

- Hybrid: an attacker must break both X25519 and ML-KEM
- No redundant X25519 keys: DH reuses the X25519 keys sent in `ehybrid`, `e`
  and `shybrid`, same as classical Noise
- More shared secrets mixed into the chaining key (6 vs 3 in option 2)
- Matches [OpenSSH][openssh-pq] and [TLS 1.3][tls-hybrid] approach: DH and
  KEM run independently, protocol KDF combines
- ML-KEM ciphertexts are smaller (1,088 bytes vs 1,120 in option 2) because
  they contain no X25519 ephemeral

We chose option 3 because it is transparent about what operations are
performed, avoids redundant cryptographic operations, and matches the
approach deployed by SSH and TLS.

## References

### KEM Combiners (security of combining key agreements)

- **Title**: KEM Combiners
- **Authors**: Federico Giacon, Felix Heuer, Bertram Poettering
- **Published**: PKC 2018
- **Paper**: https://eprint.iacr.org/2018/024
- **DOI**: https://link.springer.com/chapter/10.1007/978-3-319-76578-5_7
- **Relevance**: Proves that combining independent key agreements is IND-CCA
  secure if at least one component is. Formal basis for mixing DH and KEM
  shared secrets into the same chaining key.

### Security of Hybrid Key Encapsulation

- **Title**: Security of Hybrid Key Encapsulation
- **Authors**: Matthew Campagna, Adam Petcher
- **Published**: 2020
- **Paper**: https://eprint.iacr.org/2020/1364
- **Relevance**: Proves security of hybrid KEM constructions where the
  combined key is secure according to the strongest component. Additional
  formal grounding for combining classical and post-quantum key agreement.

### PQNoise (KEM token security)

- **Title**: Post Quantum Noise
- **Authors**: Yawning Angel, Benjamin Dowling, Andreas Hulsing, Peter Schwabe,
  Florian Weber
- **Published**: ACM CCS 2022
- **Paper**: https://eprint.iacr.org/2022/539.pdf
- **DOI**: https://dl.acm.org/doi/10.1145/3548606.3560577
- **Relevance**: Defines `ekem`/`skem` tokens, proves security in the fACCE
  model for any KEM. The paper is about post-quantum Noise, not hybrid
  patterns specifically.

### IETF Composite KEM (certificate-level, not used for handshake)

- **Title**: Composite ML-KEM for Use in the Internet X.509 Public Key
  Infrastructure and CMS
- **Draft**: draft-ietf-lamps-pq-composite-kem (Standards Track)
- **Link**: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/
- **Relevance**: Defines composite ML-KEM + X25519 for X.509 certificates and
  CMS. More relevant to Nebula's certificate format than to the handshake.
  We do not use its combiner — we follow the SSH/TLS approach instead.

### NIST SP 800-227

- **Title**: Recommendations for Key-Encapsulation Mechanisms
- **Link**: https://csrc.nist.gov/news/2025/nist-publishes-sp-800-227
- **Relevance**: NIST guidance on hybrid key encapsulation.

### FIPS 203 (ML-KEM)

- **Title**: Module-Lattice-Based Key-Encapsulation Mechanism Standard
- **Link**: https://csrc.nist.gov/pubs/fips/203/final
- **Relevance**: The NIST standard defining ML-KEM-768.

### OpenSSH hybrid key exchange (deployed precedent)

- **OpenSSH PQ page**: https://www.openssh.org/pq.html
- **Draft**: https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/
  (rev 10, in RFC Editor Queue)
- **Relevance**: OpenSSH 10.0 uses `mlkem768x25519-sha256` as its default key
  exchange. X25519 DH and ML-KEM run independently. Validates the hybrid
  X25519 + ML-KEM approach at scale.

### TLS 1.3 hybrid key exchange (deployed precedent)

- **Draft**: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
  (rev 04, Standards Track, in RFC Editor Queue)
- **Relevance**: Defines `X25519MLKEM768` for TLS 1.3. X25519 ECDHE and
  ML-KEM run independently. Another major protocol adopting the same approach.

### WireGuard + Rosenpass (alternative hybrid approach)

- **Rosenpass**: https://rosenpass.eu/
- **Source**: https://github.com/rosenpass/rosenpass
- **Relevance**: Achieves hybrid PQ security for WireGuard by running a
  separate PQ key exchange and injecting the result into WireGuard's
  pre-shared key slot. Different architecture, same goal.

### SECITC 2024 (related evaluation)

- **Title**: Evaluation of Post-Quantum and Hybrid Noise Protocol Variants
- **Link**: https://orbilu.uni.lu/bitstream/10993/63642/1/SECITC2024.pdf
- **Springer**: https://link.springer.com/chapter/10.1007/978-3-031-87760-5_12
- **Relevance**: Performance evaluation of hybrid Noise patterns (Clatter).
  Evaluates patterns similar to ours but does not provide formal proofs.

### Signal PQXDH (reviewed, not applicable)

- **Specification**: https://signal.org/docs/specifications/pqxdh/
- **Formal verification**: https://www.usenix.org/system/files/usenixsecurity24-bhargavan.pdf
- **Relevance**: Hybrid X25519 + Kyber-1024 for Signal's X3DH. Formally
  verified but X3DH-specific, not applicable to general Noise patterns.

## Wire sizes

With X25519 + ML-KEM-768 (AES-GCM and ChaCha20-Poly1305 both add a 16 byte
tag):

| Component                                       | Size (bytes) |
|-------------------------------------------------|--------------|
| DH public key (X25519), plain `e`               | 32           |
| KEM public key (ML-KEM)                         | 1,184        |
| Hybrid public key (`ehybrid`, cleartext `shybrid`) | 1,216     |
| Encrypted `shybrid` (1,216 + 16 tag)            | 1,232        |
| KEM ciphertext, `ekem` (always cleartext)       | 1,088        |
| Encrypted `skem` (1,088 + 16 tag)               | 1,104        |
| Encrypted empty payload (tag only)              | 16           |

Hybrid IX message sizes (with empty payloads):

| Message | Tokens                             | Size (bytes)                              |
|---------|------------------------------------|-------------------------------------------|
| 1       | ehybrid, shybrid                   | 1,216 + 1,216 = 2,432                     |
| 2       | ekem, skem, e, ee, se, shybrid, es | 1,088 + 1,104 + 32 + 1,232 + 16 = 3,472   |
| 3       | skem                               | 1,104 + 16 = 1,120                        |
| Total   |                                    | 7,024                                     |

Hybrid XX message sizes (with empty payloads):

| Message | Tokens                   | Size (bytes)                      |
|---------|--------------------------|-----------------------------------|
| 1       | ehybrid                  | 1,216                             |
| 2       | ekem, e, ee, shybrid, es | 1,088 + 32 + 1,232 + 16 = 2,368   |
| 3       | skem, shybrid, se        | 1,104 + 1,232 + 16 = 2,352        |
| 4       | skem                     | 1,104 + 16 = 1,120                |
| Total   |                          | 7,056                             |

The responder's `e` is plain, a 32 byte X25519 key. Once a key has been
established (in IX and XX, by the `ekem` in message 2), `shybrid`,
`skem` and the payload are encrypted and each carries a 16 byte tag: an empty
payload still costs 16 bytes, and an `skem` is 1,088 + 16 = 1,104 bytes. The
`ekem` ciphertext is always sent in cleartext. In message 1 no key exists yet,
so `ehybrid`, IX's `shybrid` and the payload are sent unencrypted. DH tokens
(`ee`, `es`, `se`) produce no wire output — they compute shared secrets from
already-exchanged keys. A non-empty payload adds its length to each message.
The tests `TestHandshakeHybridIX` and `TestHandshakeHybridXX` check each
message's size against these formulas, with a short non-empty payload.

## Impact on transport messages

Post-quantum changes are limited to the handshake. After `Split()`, both sides
hold 256-bit symmetric keys and use standard AEAD (AES-GCM or
ChaCha20-Poly1305). Transport messages are identical in size and performance
to classical Noise — no KEM material, no larger keys.

| Layer                  | Quantum threat                     | Mitigation                                          |
|------------------------|------------------------------------|-----------------------------------------------------|
| Key exchange           | [Shor's algorithm][shors] — broken | X25519 DH (`ee`) + ML-KEM (`ekem`) for forward secrecy |
| Authentication         | Shor's — broken                    | X25519 DH (`es`/`se`) + ML-KEM (`skem`) for mutual auth |
| Transport (AEAD)       | [Grover's algorithm][grovers] — halved security | 256-bit keys → 128-bit post-quantum security |

Symmetric cryptography does not require post-quantum replacements.
[Grover's algorithm][grovers] provides only a quadratic speedup to brute-force
search, halving the effective security level. With 256-bit keys, this leaves
128-bit security against quantum adversaries — the same level
[NIST considers sufficient][fips-203] for post-quantum applications.
[NIST has not published][nist-sp-800-227] post-quantum replacements for AES or
ChaCha20, and [OpenSSH][openssh-pq], [TLS 1.3][tls-hybrid], and
[WireGuard + Rosenpass][rosenpass] all make the same assessment: protect the
handshake, leave symmetric transport unchanged.

<!-- Link references -->
[noise-spec]: https://noiseprotocol.org/noise.html
[pqnoise]: https://eprint.iacr.org/2022/539.pdf
[pqnoise-facce]: https://dl.acm.org/doi/10.1145/3548606.3560577
[pqnoise-asymmetry]: https://eprint.iacr.org/2022/539.pdf#section.4.1
[kem-combiners]: https://eprint.iacr.org/2018/024
[ietf-composite-kem]: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/
[dhkem]: https://www.rfc-editor.org/rfc/rfc9180#section-4.1
[fips-203]: https://csrc.nist.gov/pubs/fips/203/final
[ind-cca]: https://en.wikipedia.org/wiki/Ciphertext_indistinguishability#IND-CCA2
[openssh-pq]: https://www.openssh.org/pq.html
[openssh-default]: https://quantumcomputingreport.com/openssh-10-0-introduces-default-post-quantum-key-exchange-algorithm/
[ssh-kex]: https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/
[tls-hybrid]: https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/
[rosenpass]: https://rosenpass.eu/
[rosenpass-how]: https://github.com/rosenpass/rosenpass
[shors]: https://en.wikipedia.org/wiki/Shor%27s_algorithm
[grovers]: https://en.wikipedia.org/wiki/Grover%27s_algorithm
[clatter]: https://github.com/jmlepisto/clatter
[clatter-27]: https://github.com/jmlepisto/clatter/issues/27
[clatter-28]: https://github.com/jmlepisto/clatter/pull/28
[noise-hfs]: https://github.com/noiseprotocol/noise_hfs_spec/blob/master/output/noise_hfs.pdf
[secitc]: https://orbilu.uni.lu/bitstream/10993/63642/1/SECITC2024.pdf
[nist-sp-800-227]: https://csrc.nist.gov/news/2025/nist-publishes-sp-800-227
