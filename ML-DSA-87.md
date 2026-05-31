# ML-DSA-87 (FIPS 204) support in NSS and Firefox

End-to-end support for the post-quantum signature algorithm **ML-DSA-87**
(NIST FIPS 204, the standardized form of CRYSTALS-Dilithium mode 5) for X.509
certificate verification and TLS 1.3 server authentication, with an in-tree
implementation in freebl.

- **Status:** working end-to-end (TLS 1.3 handshake authenticates, certificate
  chain verifies, `about:certificate` displays the algorithm). Verify is the
  production path; full keygen/sign/verify is implemented in freebl.
- **Scope:** ML-DSA-87 only. The 44/65 parameter sets are deliberately not
  enabled (see [Caveats](#caveats-and-follow-ups)).
- **Branch:** `mldsa-87-verify-impl`, three commits on top of the initial
  scaffolding.

## Algorithm facts

| Property | Value |
|---|---|
| Name | ML-DSA-87 (Dilithium mode 5) |
| OID | `2.16.840.1.101.3.4.3.19` (`id-ML-DSA-87`) |
| Public key | 2592 bytes |
| Secret key | 4896 bytes |
| Signature | 4627 bytes |
| Seed | 32 bytes |
| Pre-hash | none — ML-DSA is a *pure* signature |
| TLS 1.3 SignatureScheme | `0x0906` (`ssl_sig_mldsa_87`, draft-ietf-tls-mldsa) |

ML-DSA is a **pure** signature: the message is signed directly with no separate
digest step. In FIPS 204 the signed input is domain-separated by a prefix
`pre = (0x00, ctxlen, ctx)` where `ctx` is an optional context string (empty for
certificates and TLS).

## Architecture

There are **two independent ML-DSA verifications** in a TLS connection, on
opposite sides of the NSS boundary. Both ultimately call the same freebl code.

```
                          ┌─────────────────────────────────────────┐
  TLS 1.3 handshake       │ Gecko / PSM (libxul)                     │
  CertificateVerify       │   nsNSSCallbacks  certverifier  mozpkix  │
        │                 └─────────────────────────────────────────┘
        │                                  │ cert-chain signature
        ▼                                  ▼
  ssl/ (libssl3)                    TrustDomain::VerifyMLDSASignedData
  tls13_HandleCertificateVerify       └─ VerifyMLDSASignedDataNSS (pkixnss)
   └─ tls13_SignOrVerifyHashWithContext        │
       └─ VFY_* (cryptohi/secvfy.c)            │ CKM_ML_DSA
           │ CKM_ML_DSA                        ▼
           ▼                          ┌──────────────────────────────┐
        ┌──────────────────────────── │ softoken (pkcs11c.c)         │
        │  pk11wrap → softoken         │  NSC_Verify* → MLDSA_Verify* │
        └──────────────────────────── └──────────────────────────────┘
                                                │
                                                ▼
                                   ┌──────────────────────────────────┐
                                   │ freebl (FIPS boundary, C only)    │
                                   │  ml_dsa.c  (wrapper, buffering)   │
                                   │   └─ dilithium-pqcrystals-ref.c   │
                                   └──────────────────────────────────┘
```

1. **Certificate-chain signature** (the tbsCertificate signed by its issuer):
   `mozpkix` → `TrustDomain::VerifyMLDSASignedData` →
   `VerifyMLDSASignedDataNSS` → `CKM_ML_DSA` via pk11wrap → softoken → freebl.
2. **TLS 1.3 CertificateVerify** (the handshake transcript signed by the leaf
   key): the SSL layer builds `64×0x20 ‖ "TLS 1.3, server CertificateVerify" ‖
   0x00 ‖ transcript-hash` and verifies it through the cryptohi streaming
   `VFY_*` API with `CKM_ML_DSA` (no pre-hash) → softoken → freebl.

Both routes are uniform PKCS#11 operations — ML-DSA is *not* special-cased
outside NSS, which is what keeps the FIPS module the single source of crypto.

## Changes by component

The work is three commits. File counts are for the full series.

### Commit 1 — mozpkix / NSS TLS scaffolding (`ca36c95291`)

Adds the algorithm to the type system and dispatch, and the TLS plumbing.

- **mozpkix type system & dispatch:**
  `pkixtypes.h` adds `TrustDomain::VerifyMLDSASignedData` (pure virtual) and a
  `DigestAlgorithm::none` for pure signatures; `pkixder.{h,cpp}` adds
  `PublicKeyAlgorithm::ML_DSA` and parses the ML-DSA-87 signature OID;
  `pkixcheck.cpp` skips the digest-algorithm policy check for ML-DSA and adds an
  `ML_DSA` case to the key-size switch; `pkixverify.cpp` dispatches
  `ML_DSA` → `VerifyMLDSASignedData`; `pkixnss.{h,cpp}` implements
  `VerifyMLDSASignedDataNSS` via `CKM_ML_DSA`; `pkixc.cpp`, `pkixutil.h`,
  `pkixgtest.h` follow the new interface.
- **TrustDomain subclasses:** every subclass implements the new pure virtual —
  `NSSCertDBTrustDomain`, `AppTrustDomain`, `PDFTrustDomain`, `QWACTrustDomain`,
  `ClientAuthCertNonverifyingTrustDomain` (`TLSClientAuthCertSelection.cpp`),
  plus the CT and WebTransport verifiers (`CTLogVerifier.cpp`,
  `CTTestUtils.cpp`, `WebTransportCertificateVerifier.cpp`) and
  `CertVerifier.cpp`.
- **TLS (NSS ssl/):** `sslt.h` defines `ssl_sig_mldsa_87 = 0x0906` and
  `ssl_auth_mldsa`; `ssl3con.c` maps the scheme through the auth-alg table,
  hash type (`ssl_hash_none`), policy, auth-type and key-strength logic and
  injects ML-DSA-87 at the front of the default scheme list;
  `tls13signature.c` produces the signature AlgorithmID for the scheme.
- **Policy:** `pk11pars.c` enables ML-DSA-87 (`NSS_USE_ALG_IN_SIGNATURE |
  NSS_USE_ALG_IN_SSL_KX`).

### Commit 2 — end-to-end verification wiring (`027a70be46`)

The pieces needed for a real connection to verify and display, beyond the
scaffolding. (Initially backed by an OpenSSL shim in freebl; replaced in commit
3.)

- **freebl verify (`ml_dsa.c`):** initial `MLDSA_Verify*` implementation. Note
  the key lesson here: OpenSSL 3.5's ML-DSA only supports **one-shot**
  `EVP_DigestVerify`; the streaming `EVP_DigestVerifyUpdate` fails. Because NSS
  drives verification through a streaming `Init/Update/Final` interface, the
  context **buffers the message** and verifies it in one call at `Final`. This
  buffering invariant carries over to the final pq-crystals implementation.
- **softoken (`pkcs11.c`):** advertise `CKM_ML_DSA` and
  `CKM_ML_DSA_KEY_PAIR_GEN` (previously gated off behind
  `NSS_ENABLE_ML_DSA`).
- **mozpkix SPKI parse (`pkixcheck.cpp`):** accept the ML-DSA-87
  SubjectPublicKeyInfo OID so ML-DSA leaf/CA public keys are recognized (raw
  2592-byte key, parameters absent).
- **PSM telemetry (`nsNSSCallbacks.cpp`):** handle `ssl_auth_mldsa` in the
  post-handshake auth-algorithm histogram switch. Without this the (successful)
  handshake hit `MOZ_CRASH("impossible auth algorithm")`.
- **Cert viewer (`certviewer/content/certDecoder.mjs`):** resolve the
  ML-DSA-87 OID for both the Public Key Info algorithm and the signature
  algorithm, so `about:certificate` shows `ML-DSA-87` instead of `Unknown`.

### Commit 3 — in-tree pq-crystals implementation (`9247b1a3d0`)

Removes the OpenSSL dependency from freebl (the FIPS module boundary) and
replaces it with a vendored implementation, mirroring how freebl already
vendors `kyber-pqcrystals-ref.c` for ML-KEM.

- **`dilithium-pqcrystals-ref.c` (new, ~3700 lines):** the pq-crystals
  Dilithium reference (commit `6e00625c`), amalgamated into one translation unit
  and monomorphized to mode 5 (ML-DSA-87). Generated reproducibly; the header
  documents provenance and every change:
  - local `#include` directives removed (sources concatenated in dependency
    order),
  - `DILITHIUM_MODE` forced to 5,
  - `ref/randombytes.c` omitted — `randombytes()` is provided by `ml_dsa.c`,
  - `crypto_sign_keypair` split into a seed-taking
    `pqcrystals_dilithium5_ref_keypair_internal()` plus a random wrapper,
  - SHAKE-only (no AES variant).
  The bundled Keccak is namespaced `pqcrystals_dilithium_fips202_ref_*` so it
  cannot collide with the Kyber reference's `pqcrystals_kyber_fips202_ref_*`.
- **`dilithium-pqcrystals-ref.h` (new):** the minimal entry points freebl uses
  (sizes, `keypair_internal`, `signature_internal`, `verify_internal`).
- **`ml_dsa.c` (rewritten):** a thin wrapper over the reference implementing the
  full `MLDSA_*` API. See [Wrapper design](#wrapper-design-ml_dsac).
- **Build wiring:** `dilithium-pqcrystals-ref.c` added to `freebl_base.gypi`
  (Firefox build) and `manifest.mn` (standalone NSS).

## Wrapper design (`ml_dsa.c`)

freebl exposes a streaming context API (`MLDSAContext` with
`Init/Update/Final`) because softoken's PKCS#11 verify/sign operations are
streaming. The pq-crystals reference is one-shot. The wrapper bridges them:

- **`MLDSAContextStr`** holds the parameter set, a copy of the key (packed
  secret key for sign, public key for verify), the optional context string, and
  a growable message buffer (`msg`/`msgLen`/`msgCap`).
- **`Update`** appends to the buffer (with an unsigned-overflow guard and
  geometric growth via `PORT_Alloc`/copy/`PORT_ZFree`, since freebl does not
  export `PORT_Realloc`).
- **`Final`** builds the FIPS 204 prefix `pre = (0x00, ctxlen, ctx)` and calls
  the reference one-shot `signature_internal` / `verify_internal` over the
  buffered message, then frees the context.
- **`randombytes()`** (consumed by the reference for key generation and hedged
  signatures) is backed by `RNG_GenerateGlobalRandomBytes`; on RNG failure it
  zeroes the buffer so the code never operates on uninitialized memory.
- **Signing** chooses the per-signature randomizer `rnd` by hedge type:
  `CKH_DETERMINISTIC_REQUIRED` → all-zero `rnd` (deterministic); otherwise
  random bytes (hedged).
- **Key generation** uses the supplied 32-byte seed when present (deterministic)
  or draws one from the RNG, and retains the seed in the private key so it can
  be exported.

Only `CKP_ML_DSA_87` is accepted; other parameter sets return
`SEC_ERROR_INVALID_ARGS`.

## Design decisions and trade-offs

- **Pure signature, no pre-hash.** ML-DSA signs the message directly, so the
  pipeline introduces `DigestAlgorithm::none`, skips the digest-policy check in
  `pkixcheck.cpp`, maps the scheme to `ssl_hash_none`, and passes raw bytes
  (tbsCertificate, or the TLS transcript blob) straight to `CKM_ML_DSA`.
- **freebl is the FIPS boundary, so no OpenSSL.** The validated module is C and
  must not link or `dlopen` OpenSSL. The OpenSSL shim used during bring-up was
  always throwaway; the proper fix is an in-tree implementation.
- **pq-crystals reference, not libcrux.** NSS's preferred PQC source is libcrux
  (formally verified, extracted to C), but **libcrux has no ML-DSA-87 C
  extraction** — only ML-DSA-65, and only via its header-only `cg/` generator
  with its own glue at a different revision than NSS's vendored ML-KEM. The
  pq-crystals reference is the only route to in-tree ML-DSA-87 today, and it
  matches the existing `kyber-pqcrystals-ref.c` precedent. Its Rust counterpart
  is not adoptable: NSS has no Rust in its build, freebl is the FIPS boundary,
  and the verify path lives below the NSS boundary where Gecko's Rust crates
  cannot reach.
- **Buffering bridges streaming↔one-shot.** Both OpenSSL's ML-DSA and the
  pq-crystals reference are one-shot, so the streaming `MLDSAContext` buffers.
- **`keypair_internal` split.** Exposing a seed-taking keypair (instead of
  routing the global `randombytes` through a seed) keeps key generation
  thread-safe and supports both deterministic (seeded) and random keygen.

## Build and test

```sh
# freebl-only change (C):
./mach build binaries

# front-end-only change (certviewer .mjs):
./mach build faster
```

### Algorithm-level correctness

The vendored implementation was cross-checked against OpenSSL's ML-DSA-87 by
compiling the amalgamated file standalone:

- `keypair` + `signature_internal` produce a 4627-byte signature;
- `verify_internal` accepts it (self-consistency);
- **OpenSSL verifies the reference's signature** (reference output is
  FIPS-204/OpenSSL byte-compatible);
- **the reference verifies OpenSSL's signature** (it can validate real certs);
- a tampered message is rejected.

This is the key correctness gate: it proves freebl will validate the same
ML-DSA-87 certificate that OpenSSL produced/verified, with no OpenSSL
dependency.

### End-to-end (browser)

Test against the locally built binary, not the system Firefox (a stray system
instance will intercept the URL via remoting and the new code never runs):

```sh
pkill -f /usr/lib64/firefox            # close any system instance
NSPR_LOG_FILE=/tmp/nss.log NSPR_LOG_MODULES=ssl:5 \
MOZ_LOG=pipnss:5 MOZ_LOG_FILE=/tmp/pipnss.log \
  obj-x86_64-pc-linux-gnu/dist/bin/firefox \
  -no-remote --profile /tmp/mldsa-profile https://localhost/
```

`ssl:5` logs the TLS handshake (the CertificateVerify path); `pipnss:5` logs
Gecko certificate-chain verification. A server presenting an ML-DSA-87
certificate should connect, and `about:certificate` should show `ML-DSA-87`.

## Caveats and follow-ups

- **Reference implementation, not verified or optimized.** The pq-crystals
  reference is correct and interoperable but is not formally verified and is not
  performance-tuned. If/when libcrux ships an ML-DSA-87 C extraction, swapping to
  the verified code is the intended end state (mirroring ML-KEM).
- **ML-DSA-87 only.** The 44/65 parameter sets are not monomorphized in;
  `MLDSA_*` returns `SEC_ERROR_INVALID_ARGS` for them. Adding them means
  generating the other modes and wiring their OIDs/sizes.
- **TLS 1.2 / ServerKeyExchange gap.** `ssl_VerifySignedHashesWithPubKey`
  (`ssl3con.c`) has no `mldsaKey` case and would return
  `SEC_ERROR_UNSUPPORTED_KEYALG`. This path is not used by TLS 1.3 (which uses
  the cryptohi streaming `VFY_*` route), so it does not affect modern
  connections, but it should be filled in for completeness.
- **Cert-viewer `keysize`.** The viewer reports key size as raw public-key
  length × 8 bits (20736 for ML-DSA-87), which is not a security-strength figure
  like RSA/EC key sizes. Consider omitting it or labeling it differently.
- **Re-vendoring.** `dilithium-pqcrystals-ref.c` is generated; regenerating from
  a new upstream commit must reapply the documented changes. Upstream pin:
  pq-crystals/dilithium `6e00625c`.

## Appendix: debugging narrative

The integration surfaced four distinct failures, each one a step *further* into
a working connection. The sequence is instructive for similar PQC bring-up.

1. **(ruled out) `SEC_ERROR_UNSUPPORTED_KEYALG` risk.** Initial concern was that
   the TLS verify dispatch wasn't wired. Tracing showed TLS 1.3 routes through
   cryptohi's streaming `VFY_*` with `CKM_ML_DSA` and was correctly wired; the
   only real gap was the TLS 1.2 `ssl_VerifySignedHashesWithPubKey` path (still
   open, see caveats). Not the blocker for TLS 1.3.

2. **`SEC_ERROR_BAD_SIGNATURE`.** The first observed browser error. Crucially,
   this meant the entire dispatch chain *worked* — key extracted, mechanism
   dispatched, crypto executed — and the signature math returned "invalid." The
   cause was the freebl verify using OpenSSL's **streaming**
   `EVP_DigestVerifyUpdate`, which **returns 0 for ML-DSA** (OpenSSL 3.5 ML-DSA
   is one-shot only). Proven with a standalone test: one-shot `EVP_DigestVerify`
   succeeded while `init/update/final` failed at `update`. Fix: buffer the
   message and verify one-shot. (This invariant survived into the pq-crystals
   wrapper.)

   A subtlety worth noting: the empty `ssl:6` log that first appeared was a
   **test-methodology** artifact — the launched dev binary was remoting the URL
   to an already-running *system* Firefox, so the new NSS code never executed.
   Fixed by `pkill` + `-no-remote --profile`.

3. **`MOZ_CRASH("impossible auth algorithm")`.** The best possible signal: this
   PSM code runs only *after* a full handshake succeeds. ML-DSA had
   authenticated; Firefox then crashed recording telemetry because the
   auth-algorithm switch in `nsNSSCallbacks.cpp` had no `ssl_auth_mldsa` case.
   Fix: add the case (no key-size metric, like `ssl_kea_ecdh_hybrid`).

4. **`about:certificate` → "Algorithm: Unknown".** Connection fully working; the
   cert viewer's `getPublicKeyInfo()` only parses RSA/EC keys (via pkijs) and
   fell through to `Unknown`. Fix: resolve the ML-DSA-87 OID for the public-key
   and signature algorithms in `certDecoder.mjs`.

Finally, the OpenSSL shim itself was replaced with the in-tree pq-crystals
implementation (commit 3), confirmed byte-compatible with OpenSSL via the
standalone cross-check above.
