(in-package #:crypto-protocol)

(define-condition crypto-error (error)
  ((message :initarg :message :reader crypto-error-message :initform nil)
   (cause :initarg :cause :reader crypto-error-cause :initform nil
          :documentation "The condition this one wraps (an ASN1-ERROR, an
ENCODING-ERROR, ...), or NIL."))
  (:report (lambda (c s)
             (format s "crypto error~@[: ~a~]" (crypto-error-message c)))))

(define-condition crypto-authentication-error (crypto-error) ()
  (:report (lambda (c s)
             (format s "crypto authentication failed~@[: ~a~]"
                     (crypto-error-message c)))))

(define-condition crypto-key-error (crypto-error) ())

(define-condition crypto-unsupported (crypto-error) ())

(define-condition crypto-format-error (crypto-error) ()
  (:report (lambda (c s)
             (format s "malformed crypto input~@[: ~a~]" (crypto-error-message c))))
  (:documentation "PEM / DER / PKCS input that does not parse. CRYPTO-ERROR-CAUSE
holds the ASN1-ERROR or ENCODING-ERROR underneath, when there is one; its
restarts (e.g. CONTINUE for an ASN1-DER-VIOLATION) stay active while handlers
for this condition run."))

(define-condition crypto-jwk-error (crypto-format-error)
  ((jwk-member :initarg :member :initform nil :reader crypto-jwk-error-member
               :documentation "Name of the JWK member at fault (\"kty\", \"x\", ...), or NIL."))
  (:report (lambda (c s)
             (format s "bad JWK~@[ member ~s~]~@[: ~a~]"
                     (crypto-jwk-error-member c) (crypto-error-message c))))
  (:documentation "A JWK (RFC 7517) that JWK-PUBLIC-KEY cannot read: not a JSON
object, a member missing, not base64url, of the wrong size, or an EC point not
on its curve. The report names the member, never its value."))

(define-condition crypto-jwk-unsupported (crypto-jwk-error crypto-unsupported) ()
  (:report (lambda (c s)
             (format s "unsupported JWK~@[ ~a~]~@[: ~a~]"
                     (crypto-jwk-error-member c) (crypto-error-message c))))
  (:documentation "A well-formed JWK of a key type or curve JWK-PUBLIC-KEY does
not read (kty \"oct\", an unknown crv). A JWKS reader can skip such keys."))

(define-condition crypto-password-required (crypto-key-error) ()
  (:report (lambda (c s)
             (format s "password required~@[: ~a~]" (crypto-error-message c))))
  (:documentation "Encrypted key or bundle loaded without a password.
LOAD-PRIVATE-KEY and LOAD-PKCS12 offer the USE-PASSWORD restart."))

(define-condition crypto-bad-password (crypto-key-error) ()
  (:report (lambda (c s)
             (format s "wrong password~@[: ~a~]" (crypto-error-message c))))
  (:documentation "Encrypted key or bundle did not decrypt with the password given.
LOAD-PRIVATE-KEY and LOAD-PKCS12 offer the USE-PASSWORD restart."))

(define-condition crypto-weak-key (crypto-key-error)
  ((algorithm :initarg :algorithm :initform nil :reader crypto-weak-key-algorithm)
   (bits :initarg :bits :reader crypto-weak-key-bits)
   (minimum :initarg :minimum :reader crypto-weak-key-minimum))
  (:report (lambda (c s)
             (format s "~@[~s ~]key of ~d bits is below the ~d-bit minimum for new keys"
                     (crypto-weak-key-algorithm c) (crypto-weak-key-bits c)
                     (crypto-weak-key-minimum c))))
  (:documentation "A new key would be weaker than the policy floor (*MINIMUM-RSA-BITS*).
GENERATE-KEY-PAIR offers CONTINUE (make the key anyway) and USE-VALUE (other bits)."))
