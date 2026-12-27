# crypto-protocol

Lispy **CLOS** crypto for [cl-stack](https://github.com/egao1980/cl-stack) — recipes first, hazmat second.

| System | Role | Repo |
|--------|------|------|
| `crypto-protocol` (`stack-crypto`) | Digests, HMAC (SHA-256, SHA-512 and SHA-1 built in; legacy MD5 digest), AEAD, `seal`/`unseal`, **sign/verify** | this repo |
| `crypto-protocol/digest` | The same package with only the backend protocol, the conditions and the built-in digests and HMACs. For users that only hash: no asn1-protocol, no key files (0.12.0) | this repo |
| `crypto-backend-ironclad` | Default backend (pure Lisp; certificates and key files since 0.4.0) | [`egao1980/crypto-backend-ironclad`](https://github.com/egao1980/crypto-backend-ironclad) |
| `crypto-backend-openssl` | OpenSSL math, native X.509 overrides, PQ | [`egao1980/crypto-backend-openssl`](https://github.com/egao1980/crypto-backend-openssl) |

Shape targets: **PyCA cryptography** (Fernet/AEAD), **Java JCA**, **OpenSSL EVP**.

```lisp
(asdf:load-system "crypto-backend-ironclad")  ; pulls crypto-protocol

(let ((key (stack-crypto:generate-key))
      (pt …))
  (stack-crypto:unseal (stack-crypto:seal pt :key key) :key key))
```

Signatures (wave-1): `:ed25519`, `:rsa-pss-sha256`, `:ecdsa-p256-sha256`, and
explicit `:rsa-pkcs1-sha256` (JWT RS256 — not the recipe default).

```lisp
(multiple-value-bind (sk pk) (stack-crypto:generate-key-pair :ed25519)
  (let ((sig (stack-crypto:sign #(1 2 3) :algorithm :ed25519 :key sk)))
    (stack-crypto:verify #(1 2 3) sig :algorithm :ed25519 :key pk)))
```

`verify` fails closed (`crypto-authentication-error`).

## X.509 certificates and key files (0.3.0)

Certificates and keys are plain data: the DER bytes plus parsed fields.
Since 0.5.0 this library parses, builds and encodes them (see below).

```lisp
(asdf:load-system "crypto-backend-openssl")

(let* ((key  (stack-crypto:load-private-key #p"key.pem" :password "secret"))
       (cert (stack-crypto:load-certificate #p"cert.pem")))
  (stack-crypto:certificate-subject-string cert)    ; "CN=example.com,O=Acme,C=US"
  (stack-crypto:certificate-dns-names cert)         ; ("example.com" "www.example.com")
  (stack-crypto:certificate-fingerprint cert)       ; SHA-256 octets
  (stack-crypto:encode-private-key key :password "new")) ; encrypted PKCS#8 PEM

(let ((key (stack-crypto:generate-key-pair :ec)))
  (stack-crypto:make-self-signed-certificate
   key :subject '(("CN" . "localhost"))
       :subject-alt-names '((:dns "localhost") (:ip "127.0.0.1"))
       :days 30))
```

| Area | API |
|------|-----|
| PEM | `decode-pem` `encode-pem` |
| Certificates | `load-certificate(s)` `encode-certificate` `certificate-*` readers, `certificate-fingerprint` `certificate-valid-at-p` `verify-certificate-signature` |
| Build | `make-certificate` (`:issuer` a name or the CA certificate) `make-self-signed-certificate` |
| Keys | `load-private-key` (PKCS#8 plain / encrypted, PKCS#1, SEC1; PEM or DER) `load-public-key` `encode-private-key` (`:pkcs8` / `:traditional`) `encode-public-key` |
| PKCS#12 | `load-pkcs12` → `(values key cert extra-certs)`, `encode-pkcs12` |

Errors: `crypto-format-error`, `crypto-password-required`, `crypto-bad-password`.
`load-private-key` and `load-pkcs12` offer a `use-password` restart:

```lisp
(handler-bind ((stack-crypto:crypto-password-required
                 (lambda (c) (stack-crypto:use-password (ask-user) c))))
  (stack-crypto:load-private-key #p"key.pem"))
```

Not yet: JWK, chain building (egao1980/crypto-protocol issues).

OCI: `ghcr.io/egao1980/cl-systems/crypto-protocol:0.4.0`

## Defaults for new keys and post-quantum API (0.4.0)

Defaults follow the December 2026 guidance (reasons and sources: cl-stack
[crypto.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/crypto.md#algorithm-defaults-2026-12)):

| What | Default |
|------|---------|
| `seal` / `digest` / `hmac` | AES-256-GCM / SHA-256 / HMAC-SHA256 (unchanged) |
| `generate-key-pair :ec` | P-384 (`*default-ec-curve*`) |
| `generate-key-pair :rsa` (and RSA signature names) | 3072 bits (`*default-rsa-bits*`); under 2048 (`*minimum-rsa-bits*`) signals `crypto-weak-key` |
| `sign` / `verify` without `:algorithm` | from the key: P-384 → `:ecdsa-p384-sha384`, RSA → `:rsa-pss-sha256`, Ed25519, ML-DSA, SLH-DSA |
| `make-certificate` without `:hash` | matches the signing key: SHA-384 for P-384, SHA-512 for P-521, else SHA-256 |
| KEM | `*default-kem-algorithm*` = `:x25519-ml-kem-768` |
| PQ signature | `*default-pq-signature-algorithm*` = `:ml-dsa-65` |

`crypto-weak-key` offers `continue` (make the key anyway) and `use-value`
(other bits):

```lisp
(handler-bind ((stack-crypto:crypto-weak-key #'continue))
  (stack-crypto:generate-key-pair :rsa :bits 1024))   ; legacy interop only
```

Post-quantum (needs a backend that has it, e.g. `crypto-backend-openssl`
0.2.0; others signal `crypto-unsupported`):

```lisp
;; KEM: ML-KEM-512/768/1024 (FIPS 203) and the X25519 + ML-KEM-768 hybrid
(multiple-value-bind (sk pk) (stack-crypto:generate-kem-key-pair :x25519-ml-kem-768)
  (multiple-value-bind (secret ciphertext) (stack-crypto:kem-encapsulate pk)
    (equalp secret (stack-crypto:kem-decapsulate sk ciphertext))))   ; → T

;; Signatures: :ml-dsa-44/65/87 (FIPS 204), :slh-dsa-sha2-128s … :slh-dsa-shake-256f (FIPS 205)
(multiple-value-bind (sk pk) (stack-crypto:generate-key-pair :ml-dsa-65)
  (stack-crypto:verify msg (stack-crypto:sign msg :key sk) :key pk))
```

Hybrid KEM keys have no standard DER yet: their `key-encoding` is `:raw`.

Companion: [`secrets-protocol`](https://github.com/egao1980/secrets-protocol).

## Certificates, CSRs, key files and PKCS#12 in Lisp (0.5.0)

Parsing and building moved into this library, on
[asn1-protocol](https://github.com/egao1980/asn1-protocol) (`asn1-pkix`
schemas) and encoding-protocol (PEM base64). Backends keep only the math:
sign / verify, digest, HMAC, PBKDF2, AES-CBC, random bytes, key generation.
So `crypto-backend-ironclad` loads, builds and verifies certificates on every
OS; `crypto-backend-openssl` may keep native overrides.

| New | API |
|-----|-----|
| CSRs (PKCS#10) | `make-csr` `load-csr` `encode-csr` `verify-csr-signature` `csr-*` readers; `make-certificate :request csr` |
| Raw fields | `certificate-extensions` (`(oid critical der)`), `certificate-tbs-der`, `certificate-signature` |
| Keys from numbers | `make-private-key` `make-public-key` `key-components` |
| ECDSA forms | `ecdsa-raw-to-der` `ecdsa-der-to-raw` (r‖s ↔ DER) |
| Backend math | `backend-random-bytes` `backend-pbkdf2` `backend-cbc-encrypt` `backend-cbc-decrypt` `backend-pkcs12-kdf` `backend-derive-public-key` |
| Knobs | `*pbkdf2-iterations*` (100000, for files we encrypt), `*max-kdf-iterations*` (1000000, for files we read; `continue` restart) |

Untrusted input: certificates, keys and bundles are parsed under asn1's
limits (`asn1:*max-input-length*`, `*max-depth*`, `*max-elements*`). ASN.1 and
base64 errors come out as `crypto-format-error` with the original in
`crypto-error-cause`. A fuzz test (6000 mutants of certs, CSRs, keys and
PKCS#12) checks that only `crypto-error`s come out.

Changed: `certificate-signature-algorithm` is now the asn1 OID name
(`:sha256-with-rsa-encryption`, `:ecdsa-with-sha384`, `:ml-dsa-65`). The PEM
generics `backend-decode-pem` / `backend-encode-pem` are gone.

PKCS#12 reads PBES2 (AES-CBC, PBKDF2-HMAC-SHA1/2) and legacy 3DES bags with an
HMAC-SHA1/2 MAC; it writes what OpenSSL 3 writes (AES-256-CBC, HMAC-SHA256).
RC2-40 and PBMAC1 are refused with `crypto-unsupported`.

Cross-checks: [Java](tests/java/) (JDK + Bouncy Castle 1.87) is the main
reference, PyCA the second. `tests/java/run.sh gen` made the fixtures in
`tests/fixtures/java/` (certificates, CSR, PKCS#8, keytool and KeyStore
PKCS#12, ML-DSA); the JDK's reading of them and of the Lisp-made files is in
the `java-gold.sexp` files, and `tests/java/check.sh` (a CI job) re-reads
them. The real-math checks (MACs, PBKDF2, signatures both ways) run in the
backend repos.

0.5.1: ECDSA certificates may pair any curve with any SHA hash (a P-384 CA
signing with SHA-256): sign keywords `:ecdsa-p384-sha256` and so on.

## Built-in SHA-256 and HMAC-SHA256 (0.6.0)

SHA-256 and HMAC-SHA256 work with no backend loaded. They are pure Lisp
(`(unsigned-byte 32)` arithmetic) and run on SBCL, CCL, ECL and ABCL.

```lisp
(asdf:load-system "crypto-protocol/digest")   ; no backend, no asn1-protocol
(stack-crypto:digest octets)                  ; SHA-256, 32 octets
(stack-crypto:hmac key octets)                ; HMAC-SHA256
(let ((h (stack-crypto:make-hasher nil :sha256)))  ; incremental
  (stack-crypto:update! h chunk :start 0 :end n)
  (stack-crypto:finalize h))
```

Which one runs:

- A backend in `*crypto-backend*` (or `:backend`) always takes over: once
  `crypto-backend-ironclad` or `-openssl` is loaded, it does the hashing.
- With no backend (`*crypto-backend*` NIL, or `:backend nil`), `:sha256`
  uses the built-in code. A NIL backend for `make-hasher` / `make-mac-ctx`
  means the built-in one too.
- Other algorithms (`:sha384`, `:sha224`, ...) still need a backend and signal
  `crypto-error` without one. `:sha512` is built in since 0.7.0, `:sha1`
  since 0.8.0 (below).

Tests: all NIST CAVP SHA-256 vectors (ShortMsg, LongMsg, Monte Carlo) and
HMAC `[L=32]` vectors (`tests/fixtures/nist/`), plus 80 random inputs whose
digests and MACs come from the JDK and Bouncy Castle
(`tests/fixtures/sha256/gold.sexp`, made by `tests/java/run.sh digest`; the
CI job re-checks them, and `check-python.py` checks them against Python
`hashlib`). Speed matches the copy that cl-stack-pathlib carried.

## Built-in SHA-512 and HMAC-SHA512 (0.7.0)

`:sha512` works with no backend too, with the same rules as `:sha256`:

```lisp
(stack-crypto:digest octets :algorithm :sha512)    ; 64 octets
(stack-crypto:hmac key octets :algorithm :sha512)  ; HMAC-SHA512
(stack-crypto:make-hasher nil :sha512)             ; incremental
```

Two compression functions give the same results. SBCL (64-bit) uses
`(unsigned-byte 64)` words. CCL, ECL and ABCL use each word as two
`(unsigned-byte 32)` halves: there 64-bit words are bignums, and the u64
code ran about 100x slower. A test checks the two against each other.

0.7.0 and 0.7.1 also make SHA-256 faster: on SBCL rotations go through
the `sb-rotate-byte` contrib (one instruction on x86-64 and arm64), and on
every Lisp rounds 16-63 compute the message schedule as they use it. Both
built-in hashes are now faster than ironclad's on SBCL.

Speed on an M-series Mac, MiB/s, streaming 1 MiB chunks:

| Lisp | SHA-256 | SHA-512 |
|------|--------:|--------:|
| SBCL 2.6 | 268 (0.6.0: 138; ironclad 221) | 434 (ironclad 246) |
| CCL 1.14 | 156 | 55 |
| ECL | 135 | 30 |
| ABCL 1.9 | 38 | 11 |

Tests: all NIST CAVP SHA-512 vectors (ShortMsg, LongMsg, Monte Carlo) and
HMAC `[L=64]` vectors, plus 80 random inputs whose digests and MACs come
from the JDK and Bouncy Castle (`tests/fixtures/sha512/gold.sexp`, made by
`tests/java/run.sh digest INPUTS sha512`; `check-python.py` checks them
against Python `hashlib`). crypto-backend-ironclad's tests check that
ironclad gives the same digests.

## Built-in SHA-1 and HMAC-SHA1 (0.8.0)

`:sha1` works with no backend too, same rules as `:sha256`:

```lisp
(stack-crypto:digest octets :algorithm :sha1)    ; 20 octets
(stack-crypto:hmac key octets :algorithm :sha1)  ; HMAC-SHA1
(stack-crypto:make-hasher nil :sha1)             ; incremental
```

SHA-1 is for interop only: cache keys (the AWS SSO token cache file name),
git object ids, HMAC-SHA1 for TOTP / HOTP, legacy PKCS#12 MACs. It is not
collision resistant: never use it for signatures or new integrity checks.

Tests: all NIST CAVP SHA-1 vectors (ShortMsg, LongMsg, Monte Carlo), HMAC
`[L=20]` vectors, the FIPS 180 million-`a` message, RFC 2202 and RFC 6238
cases, plus 80 random inputs whose digests and MACs come from the JDK and
Bouncy Castle (`tests/fixtures/sha1/gold.sexp`, made by
`tests/java/run.sh digest INPUTS sha1`; `check-python.py` checks them
against Python `hashlib` and PyCA).

OCI: `ghcr.io/egao1980/cl-systems/crypto-protocol:0.8.0`

## Built-in MD5 (0.10.0, legacy)

`:md5` digests work with no backend (RFC 1321, pure Lisp):

```lisp
(stack-crypto:digest octets :algorithm :md5)  ; 16 octets
(stack-crypto:make-hasher nil :md5)           ; incremental
```

MD5 is legacy, for checksums and interop only: Quicklisp archive MD5s
(cl-repository's Quicklisp exporter), Content-MD5 headers. It is broken:
never use it for signatures, passwords or new integrity checks. No
HMAC-MD5 is built in.

Tests: the RFC 1321 A.5 suite, block-boundary lengths (55-65, 119-129
octets), 1 MiB and the million-`a` message, checked against Python
`hashlib`, one-shot and incremental.

## JWK import, AEAD tag rule (0.11.0)

`jwk-public-key` reads a JSON Web Key (RFC 7517) into a `public-key`. The
JWK is a JSON object as json-protocol decodes it (hash-table or alist, string
keys):

```lisp
(stack-crypto:jwk-public-key
 '(("kty" . "OKP") ("crv" . "Ed25519")
   ("x" . "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")))
;; => #<CRYPTO-PROTOCOL:PUBLIC-KEY :ED25519>
```

- `kty` `RSA` (`n`, `e`), `EC` (`crv` P-256 / P-384 / P-521 / secp256k1;
  `x`, `y` full length, point checked on the curve), `OKP` (Ed25519, Ed448,
  X25519, X448). base64url without padding.
- Private members (`d`, ...) and `use` / `key_ops` / `alg` / `kid` are
  ignored. Picking a key out of a JWKS is the caller's job.
- `crypto-jwk-unsupported` (also `crypto-unsupported`): another `kty` or
  `crv`, skip the key. `crypto-jwk-error` (a `crypto-format-error`):
  malformed; `crypto-jwk-error-member` names the member, never its value.

Tests: RFC 7517 A.1, RFC 7520 3.1 / 3.3, RFC 8037 A.2 / A.6 / A.7 and
generated P-384, secp256k1, Ed448 keys: the SubjectPublicKeyInfo agrees with
JCA + Bouncy Castle (`tests/java/run.sh jwk`, checked in CI) and PyCA
(`tests/fixtures/jwk/gen.py`) for 10 of 10 keys.

Also in 0.11.0:

- `aead-decrypt` / `backend-aead-decrypt`: the tag must be 16 octets for
  every backend, else `crypto-authentication-error` (an `:around` method on
  `crypto-backend` checks it before the backend runs).
- `seal` without `:key` signals `crypto-key-error` (it used to seal under a
  random key and drop it).
- RFC 4514 subject strings escape a leading `#` of a string value
  (`CN=\#04024869`); only values of non-string types print as `#hex`.

## License

MIT
