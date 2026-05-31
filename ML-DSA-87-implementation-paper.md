# Integrating ML-DSA-87 (FIPS 204) into the NSS/Firefox Certificate and TLS Stack: An Implementation Report

## Abstract

We report on the end-to-end integration of the post-quantum digital signature
algorithm ML-DSA-87 (NIST FIPS 204; CRYSTALS-Dilithium parameter set 5) into
Mozilla's Network Security Services (NSS) and the Firefox browser, covering both
X.509 certificate-chain validation and TLS 1.3 server authentication. The work
spans seven subsystems across two trust domains separated by a FIPS-140 module
boundary: the `mozpkix` path-validation library, the NSS TLS implementation, the
PKCS#11 software token (softoken), the freebl cryptographic core, the Gecko
certificate verifier and PSM layer, and the certificate-viewer UI. Because
freebl is the FIPS module boundary and may not depend on third-party crypto
libraries, we vendor an in-tree implementation of ML-DSA-87 derived from the
pq-crystals Dilithium reference, after establishing that the formally verified
alternative (libcrux) does not currently provide a C extraction of the 87
parameter set. We validate correctness by cross-checking signatures bidirectionally
against OpenSSL 3.5, and we report microbenchmarks of the reference
implementation. We additionally document four integration faults encountered
during bring-up, each of which is characteristic of post-quantum-signature
integration into a mature C-based TLS/PKI stack, and their resolutions.

**Keywords:** post-quantum cryptography, ML-DSA, Dilithium, FIPS 204, TLS 1.3,
X.509, NSS, PKCS#11.

## 1. Introduction

The standardization of lattice-based signatures by NIST in FIPS 204 (ML-DSA)
creates pressure to deploy quantum-resistant authentication in the Web PKI ahead
of cryptographically relevant quantum computers. While key establishment has a
relatively contained integration surface — TLS already negotiates key shares,
and Firefox/NSS ships ML-KEM hybrid key exchange — *signature* migration is
broader: a signature algorithm must thread through certificate parsing, path
building, signature-algorithm policy, the TLS handshake's CertificateVerify, the
PKCS#11 mechanism layer, the low-level crypto provider, and user-facing
certificate inspection.

This report documents adding ML-DSA-87 to NSS and Firefox for two purposes:
verifying that an ML-DSA-87-signed certificate chain is valid, and verifying the
TLS 1.3 CertificateVerify message produced by a server holding an ML-DSA-87 leaf
key. The contribution is not new cryptography but a concrete account of the
*integration engineering*: where a pure (non-pre-hashed) lattice signature
diverges from the RSA/ECDSA assumptions baked into a long-lived codebase, how to
satisfy a FIPS-module boundary that forbids external crypto dependencies, and
what fails — observably — when those assumptions are violated.

## 2. Background

### 2.1 ML-DSA-87

ML-DSA is the FIPS 204 standardization of CRYSTALS-Dilithium. Parameter set 87
(Dilithium mode 5) targets NIST security category 5. Relevant encodings:

| Property | Value |
|---|---|
| OID (`id-ML-DSA-87`) | `2.16.840.1.101.3.4.3.19` |
| Public key | 2592 bytes |
| Secret key | 4896 bytes |
| Signature | 4627 bytes |
| Seed | 32 bytes |

Two properties matter for integration. First, ML-DSA is a **pure** signature:
unlike RSASSA-PKCS1/PSS or ECDSA, there is no separate message digest step; the
message is signed directly. Second, FIPS 204 domain-separates the signed input
with a prefix `pre = (0x00, ctxlen, ctx)`, where `ctx` is an optional context
string (empty for certificates and for TLS CertificateVerify in
draft-ietf-tls-mldsa). Signing is randomized ("hedged") by default but supports
a deterministic mode.

### 2.2 NSS, freebl, and the FIPS boundary

NSS is layered. From the bottom: **freebl** provides cryptographic primitives;
**softoken** is the software PKCS#11 token built on freebl; **pk11wrap**
abstracts PKCS#11; **cryptohi** provides high-level sign/verify; **ssl**
implements TLS; and **mozpkix** performs certificate path validation. Firefox
(Gecko/libxul) consumes NSS through the certificate verifier and PSM.

freebl (with softoken) constitutes the **FIPS 140 cryptographic module
boundary**. The validated artifact is C; the module must not link or dynamically
load third-party cryptographic libraries. This single constraint dictates the
central design decision in §4.3: ML-DSA must be implemented *inside* the tree,
not delegated to a system library.

### 2.3 Two signature checks, one provider

A single TLS 1.3 connection to an ML-DSA-87 server performs two distinct ML-DSA
verifications:

1. **Certificate-chain signature** — the issuer's signature over each
   `tbsCertificate`, checked by `mozpkix` during path validation.
2. **TLS 1.3 CertificateVerify** — the leaf key's signature over the handshake
   transcript context, checked by the NSS TLS layer.

These are on opposite sides of the NSS public API and use different call paths,
but both terminate at the same `CKM_ML_DSA` PKCS#11 mechanism in softoken and
the same freebl routine — preserving the invariant that all cryptography flows
through the FIPS module.

## 3. System Architecture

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
        pk11wrap ───────────────────▶│ softoken: NSC_Verify*         │
                                      │   → MLDSA_Verify*             │
                                      └──────────────────────────────┘
                                                │
                                                ▼
                                   ┌──────────────────────────────────┐
                                   │ freebl (FIPS boundary, C only)    │
                                   │  ml_dsa.c  (streaming → one-shot) │
                                   │   └─ dilithium-pqcrystals-ref.c   │
                                   └──────────────────────────────────┘
```

The TLS 1.3 path is notable: NSS verifies CertificateVerify through cryptohi's
*streaming* `VFY_CreateContextWithAlgorithmID`/`VFY_Begin`/`VFY_Update`/
`VFY_End` API with the combined mechanism `CKM_ML_DSA`. With a combined
mechanism the context streams raw bytes into the PKCS#11 verify operation with no
pre-hash, which is exactly the semantics ML-DSA requires. The signed input is the
standard TLS 1.3 construction `0x20×64 ‖ "TLS 1.3, server CertificateVerify" ‖
0x00 ‖ Transcript-Hash`.

## 4. Implementation

### 4.1 Type system and path-validation dispatch (mozpkix)

We extend `mozilla::pkix` minimally and uniformly:

- `TrustDomain` gains a pure-virtual `VerifyMLDSASignedData(data, signature,
  subjectPublicKeyInfo)`; every concrete subclass implements it (real
  implementation via `VerifyMLDSASignedDataNSS`, or an unreachable stub for
  domains that never reach signature verification).
- `PublicKeyAlgorithm::ML_DSA` and `DigestAlgorithm::none` are introduced; the
  latter encodes "pure signature, no pre-hash."
- The DER layer parses the ML-DSA-87 signature OID and (in
  `CheckSubjectPublicKeyInfoContents`) the SubjectPublicKeyInfo OID, accepting a
  raw 2592-byte key with absent parameters.
- `CheckSignatureAlgorithm` skips the digest-algorithm policy check for ML-DSA
  (there is no digest), and the verify dispatcher routes `ML_DSA` to the new
  TrustDomain method.

### 4.2 TLS 1.3 integration (NSS ssl)

`ssl_sig_mldsa_87 = 0x0906` and `ssl_auth_mldsa` are defined and threaded
through the signature-scheme machinery: the auth-algorithm mechanism table
(`CKM_ML_DSA`), hash-type mapping (`ssl_hash_none`), scheme→auth-type and
auth-type→OID mappings, key-strength acceptance for `mldsaKey`, and the
signature-AlgorithmID construction for the scheme. ML-DSA-87 is injected at the
front of the default signature-scheme list so it is offered preferentially.
Algorithm policy (`pk11pars.c`) enables the OID for signatures and TLS.

### 4.3 The cryptographic core (freebl)

**Decision: vendor pq-crystals, not libcrux.** NSS's established pattern for
post-quantum primitives is to use libcrux — formally verified Rust mechanically
extracted to C — as it does for ML-KEM. We investigated adopting libcrux for
ML-DSA-87 and found it infeasible at present: at the libcrux revision NSS pins
(and at upstream `main`), the ML-DSA C extraction covers **only ML-DSA-65**, is
produced by a different (header-only) generator than the karamel pipeline NSS
uses for ML-KEM, and bundles its own glue headers at a third revision. Adopting
libcrux's *Rust* directly is also ruled out: NSS contains no Rust and its build
invokes no Cargo; freebl is the FIPS boundary; and the verification call sites
sit *below* the NSS boundary, unreachable from Gecko's Rust crates. We therefore
vendor the **pq-crystals Dilithium reference** (commit `6e00625c`), which
provides all parameter sets including 87 and matches the existing
`kyber-pqcrystals-ref.c` precedent for ML-KEM.

**Amalgamation.** The reference's `ref/` sources are concatenated, in dependency
order, into a single translation unit `dilithium-pqcrystals-ref.c`, generated
reproducibly by script. Transformations, documented in the file header: local
`#include`s removed; `DILITHIUM_MODE` forced to 5 (monomorphizing to ML-DSA-87);
`ref/randombytes.c` omitted (entropy is supplied by freebl); SHAKE-only (no AES
variant). The bundled Keccak is namespaced `pqcrystals_dilithium_fips202_ref_*`
to avoid colliding with the Kyber reference's Keccak in the same library.
`crypto_sign_keypair` is split into a seed-taking
`pqcrystals_dilithium5_ref_keypair_internal()` plus a random wrapper, enabling
both deterministic (seeded) and random key generation without global state.

**Streaming-to-one-shot bridge.** The reference signs/verifies a complete
message in one call, whereas NSS drives an `MLDSAContext` with
`Init`/`Update`/`Final`. The rewritten `ml_dsa.c` therefore buffers the message
across `Update` calls (geometric growth via `PORT_Alloc`/copy/`PORT_ZFree`,
since freebl does not export `PORT_Realloc`) and runs the one-shot
sign/verify in `Final`, building the FIPS 204 prefix `pre = (0x00, ctxlen, ctx)`
from the supplied context. `randombytes()` is backed by
`RNG_GenerateGlobalRandomBytes`. Signing selects the per-signature randomizer by
hedge type (`CKH_DETERMINISTIC_REQUIRED` → zero; otherwise random). Only
`CKP_ML_DSA_87` is accepted. The source is wired into `freebl_base.gypi`
(Firefox build) and `manifest.mn` (standalone NSS).

### 4.4 Telemetry and UI

Two consumer-side fixes complete the path: PSM's post-handshake
auth-algorithm histogram switch gains an `ssl_auth_mldsa` case (its absence
caused a hard `MOZ_CRASH` *after* a successful handshake — see §5.3), and the
certificate viewer resolves the ML-DSA-87 OID for both the public-key and
signature algorithms so `about:certificate` shows the algorithm name rather than
"Unknown."

## 5. Evaluation

### 5.1 Correctness

Because the reference is not formally verified, we validate it by
interoperability against an independent FIPS 204 implementation (OpenSSL 3.5).
Compiling the amalgamated unit standalone, we confirm:

1. keygen + sign produce a 4627-byte signature; the reference verifies it
   (self-consistency);
2. **OpenSSL verifies the reference's signatures** (the reference's public keys
   and signatures are FIPS-204 byte-compatible);
3. **the reference verifies OpenSSL's signatures** (it accepts keys/signatures
   produced by independent implementations, i.e. real certificates);
4. a single-bit message perturbation is rejected.

Property (2)+(3) bidirectionally is the decisive correctness gate: it
establishes that freebl validates exactly the ML-DSA-87 material that the
ecosystem (here, the OpenSSL-generated test certificate) produces, with no
OpenSSL dependency in the shipped path.

### 5.2 Performance

Microbenchmarks of the vendored reference (portable C, no AVX2), single-threaded,
on an AMD Ryzen 7 7730U, averaged over 500 iterations with a 256-byte message:

| Operation | Latency | Throughput |
|---|---|---|
| Key generation | 0.180 ms | ~5,560 ops/s |
| Sign (deterministic) | 0.365 ms | ~2,740 ops/s |
| Verify | 0.188 ms | ~5,310 ops/s |

Verification — the dominant browser operation (once per certificate and once per
handshake) — costs ~0.19 ms. For comparison this is well within the budget of a
TLS handshake on the same class of hardware; ML-DSA's cost profile is dominated
by the ~4.6 KB signature and ~2.6 KB key on the wire rather than CPU. These are
*reference*-implementation numbers; the optimized (AVX2) Dilithium code is
several times faster and would be the basis of any production-performance claim.

### 5.3 Integration findings

Bring-up surfaced four faults, each progressively *deeper* into a working
connection — a useful diagnostic signature for PQC-signature integration:

1. **Dispatch (ruled out).** Concern that the TLS verify dispatch was unwired
   proved unfounded for TLS 1.3, which routes through cryptohi's streaming
   `VFY_*`. Only the legacy TLS 1.2 `ssl_VerifySignedHashesWithPubKey` lacks an
   `mldsaKey` case (see §7).
2. **`SEC_ERROR_BAD_SIGNATURE`.** Significantly, this proves the *entire*
   dispatch chain functions and the cryptographic verify executed and returned
   "invalid." Root cause: the bring-up shim used OpenSSL's *streaming*
   `EVP_DigestVerifyUpdate`, which **returns failure for ML-DSA** (OpenSSL 3.5
   supports only the one-shot `EVP_DigestVerify`). The fix — buffer and verify
   one-shot — became a permanent invariant of the design. A secondary
   methodological artifact (an empty handshake log) was traced to the freshly
   built binary remoting the URL to an already-running *system* Firefox; running
   with `-no-remote` and a dedicated profile was required to exercise the new
   code.
3. **`MOZ_CRASH("impossible auth algorithm")`.** This fires only *after* a fully
   successful handshake, in PSM telemetry; ML-DSA had authenticated and the
   switch lacked an `ssl_auth_mldsa` arm.
4. **`about:certificate` "Algorithm: Unknown."** A purely cosmetic terminal
   issue: the viewer parses only RSA/EC keys and fell through for ML-DSA until
   the OID was resolved.

The progression `dispatch → bad-signature → post-handshake-crash → UI`
illustrates that a PQC signature touches strictly more of the stack than a new
curve or hash, and that "later" errors are evidence of "earlier" success.

## 6. Discussion

The pervasive friction is that decades-old TLS/PKI code encodes a *hash-then-sign*
model. ML-DSA's purity forces an explicit "no digest" concept
(`DigestAlgorithm::none`, `ssl_hash_none`) at every layer that previously assumed
a digest OID, and exposes call paths (telemetry, UI) that enumerate signature
families. The FIPS boundary is the other dominant force: it converts "use a good
library" into "vendor and own an implementation," and it is precisely why the
verified-Rust source cannot be consumed directly despite being the strategically
preferred option. The streaming/one-shot impedance mismatch recurs across
providers (it bit both OpenSSL and the reference), suggesting that any
PKCS#11-fronted ML-DSA needs message buffering regardless of backend.

## 7. Limitations and Future Work

- **Not formally verified, not optimized.** The reference is correct and
  interoperable but lacks formal verification and AVX2 optimization. The intended
  end state is to switch to libcrux once it provides an ML-DSA-87 C extraction,
  mirroring ML-KEM.
- **ML-DSA-87 only.** The 44/65 parameter sets are not monomorphized in;
  `MLDSA_*` returns `SEC_ERROR_INVALID_ARGS` for them.
- **TLS 1.2 path.** `ssl_VerifySignedHashesWithPubKey` lacks an `mldsaKey` case
  (TLS 1.3 is unaffected); it should be completed for robustness.
- **Side channels and entropy failure.** The reference's constant-time
  properties and behavior under RNG failure (currently zero-fill) warrant review
  before any high-assurance deployment.
- **Certificate-viewer semantics.** The displayed "key size" is the raw key
  length in bits, not a comparable security-strength metric.

## 8. Conclusion

We integrated ML-DSA-87 end-to-end into NSS and Firefox for certificate and TLS
1.3 server authentication, with an in-tree pq-crystals implementation that
respects the freebl FIPS-module boundary. Correctness is established by
bidirectional interoperability with OpenSSL; the reference performs verification
in ~0.19 ms on commodity hardware. The integration narrative — four faults from
dispatch to UI — documents the breadth of a pure post-quantum signature's
footprint in a mature TLS/PKI stack and should transfer to comparable
deployments and to the other ML-DSA parameter sets.

## References

1. NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard.* 2024.
2. L. Ducas et al. *CRYSTALS-Dilithium: Algorithm Specifications and Supporting
   Documentation.* pq-crystals.org.
3. pq-crystals/dilithium reference implementation. github.com/pq-crystals/dilithium
   (commit `6e00625c`).
4. IETF LAMPS WG. *Internet X.509 Public Key Infrastructure: Algorithm
   Identifiers for ML-DSA* (draft-ietf-lamps-dilithium-certificates).
5. IETF TLS WG. *Use of ML-DSA in TLS 1.3* (draft-ietf-tls-mldsa).
6. RFC 8446. *The Transport Layer Security (TLS) Protocol Version 1.3.*
7. Cryspen. *libcrux* verified cryptography. github.com/cryspen/libcrux.
8. Mozilla. *Network Security Services (NSS)* documentation,
   firefox-source-docs.mozilla.org.
9. OpenSSL 3.5 ML-DSA implementation (used as the independent interoperability
   oracle).
10. Companion engineering reference: `ML-DSA-87.md` (this repository).
```
