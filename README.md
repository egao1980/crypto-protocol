# crypto-protocol

Lispy **CLOS** crypto for [cl-stack](https://github.com/egao1980/cl-stack) — recipes first, hazmat second.

| System | Role | Repo |
|--------|------|------|
| `crypto-protocol` (`stack-crypto`) | Digests, HMAC, AEAD, `seal`/`unseal`, **sign/verify** | this repo |
| `crypto-backend-ironclad` | Default backend | [`egao1980/crypto-backend-ironclad`](https://github.com/egao1980/crypto-backend-ironclad) |
| `crypto-backend-openssl` | X.509, key files, PKCS#12 (OpenSSL) | [`egao1980/crypto-backend-openssl`](https://github.com/egao1980/crypto-backend-openssl) |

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
A backend (`crypto-backend-openssl`) parses, builds and encodes them.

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

Not yet: CSRs, JWK, signing with OpenSSL keys (egao1980/crypto-protocol issues).

OCI: `ghcr.io/egao1980/cl-systems/crypto-protocol:0.3.0`

Companion: [`secrets-protocol`](https://github.com/egao1980/secrets-protocol).

## License

MIT
