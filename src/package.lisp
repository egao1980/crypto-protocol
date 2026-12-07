(defpackage #:crypto-protocol
  (:use #:cl)
  (:nicknames #:stack-crypto)
  (:export #:crypto-error
           #:crypto-authentication-error
           #:crypto-key-error
           #:crypto-unsupported
           #:crypto-error-message
           #:crypto-format-error
           #:crypto-password-required
           #:crypto-bad-password
           #:use-password

           #:crypto-backend
           #:*crypto-backend*

           #:backend-digest
           #:backend-hmac
           #:backend-aead-encrypt
           #:backend-aead-decrypt
           #:backend-sign
           #:backend-verify
           #:backend-generate-key-pair
           #:make-hasher
           #:make-mac-ctx
           #:update!
           #:finalize

           #:digest
           #:hmac
           #:aead-encrypt
           #:aead-decrypt
           #:seal
           #:unseal
           #:generate-key
           #:sign
           #:verify
           #:generate-key-pair

           ;; Defaults (2026-12) and post-quantum
           #:*default-ec-curve*
           #:*default-rsa-bits*
           #:*minimum-rsa-bits*
           #:*default-kem-algorithm*
           #:*default-pq-signature-algorithm*
           #:crypto-weak-key
           #:crypto-weak-key-algorithm
           #:crypto-weak-key-bits
           #:crypto-weak-key-minimum
           #:signature-algorithm-for-key
           #:certificate-hash-for-key
           #:+kem-algorithms+
           #:+ml-dsa-algorithms+
           #:+slh-dsa-algorithms+
           #:kem-algorithm-p
           #:pq-signature-algorithm-p
           #:generate-kem-key-pair
           #:kem-encapsulate
           #:kem-decapsulate
           #:backend-generate-kem-key-pair
           #:backend-kem-encapsulate
           #:backend-kem-decapsulate
           #:key-encoding

           ;; X.509 / key files
           #:crypto-key
           #:private-key
           #:public-key
           #:key-der
           #:key-algorithm
           #:key-size
           #:key-curve
           #:private-key-public-key
           #:certificate
           #:certificate-der
           #:certificate-version
           #:certificate-serial-number
           #:certificate-subject
           #:certificate-subject-string
           #:certificate-issuer
           #:certificate-issuer-string
           #:certificate-not-before
           #:certificate-not-after
           #:certificate-subject-alt-names
           #:certificate-dns-names
           #:certificate-key-usage
           #:certificate-extended-key-usage
           #:certificate-ca-p
           #:certificate-path-length
           #:certificate-signature-algorithm
           #:certificate-signature-algorithm-oid
           #:certificate-public-key
           #:certificate-valid-at-p
           #:certificate-self-issued-p
           #:certificate-fingerprint
           #:decode-pem
           #:encode-pem
           #:load-certificate
           #:load-certificates
           #:encode-certificate
           #:load-private-key
           #:load-public-key
           #:encode-private-key
           #:encode-public-key
           #:make-certificate
           #:make-self-signed-certificate
           #:verify-certificate-signature
           #:load-pkcs12
           #:encode-pkcs12
           #:backend-decode-pem
           #:backend-encode-pem
           #:backend-load-certificates
           #:backend-load-private-key
           #:backend-load-public-key
           #:backend-encode-private-key
           #:backend-encode-public-key
           #:backend-make-certificate
           #:backend-verify-certificate-signature
           #:backend-load-pkcs12
           #:backend-encode-pkcs12

           #:+seal-magic+
           #:+seal-nonce-length+
           #:+seal-tag-length+
           #:+seal-key-length+))

(in-package #:crypto-protocol)
