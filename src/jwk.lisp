(in-package #:crypto-protocol)

;;; JWK (RFC 7517) → PUBLIC-KEY. Key types: RSA and EC (RFC 7518 6.2 / 6.3,
;;; crv P-256 / P-384 / P-521, RFC 8812 secp256k1) and OKP (RFC 8037: Ed25519,
;;; Ed448, X25519, X448). Members are base64url without padding (RFC 7515 2).

(defparameter +jwk-ec-curves+
  ;; crv curve p a b (short Weierstrass y^2 = x^3 + ax + b over GF(p))
  '(("P-256" :p-256
     #xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
     #xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
     #x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
    ("P-384" :p-384
     #xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
     #xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc
     #xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef)
    ("P-521" :p-521
     #x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
     #x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc
     #x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00)
    ("secp256k1" :secp256k1
     #xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f 0 7))
  "EC curves a JWK may name, with the field prime and coefficients (SEC 2).")

(defparameter +jwk-okp-curves+
  '(("Ed25519" :ed25519 32) ("Ed448" :ed448 57) ("X25519" :x25519 32) ("X448" :x448 56))
  "OKP curves (RFC 8037 2): crv, key algorithm, public key octets.")

(defparameter *jwk-max-rsa-bits* 16384
  "Largest RSA modulus JWK-PUBLIC-KEY reads (the JDK's limit).")

(defun %jwk-fail (member class format &rest args)
  (error class :member member :message (apply #'format nil format args)))

(defun %jwk-member (jwk name)
  "Value of member NAME of JWK (a hash-table or an alist, string keys), or NIL."
  (cond ((hash-table-p jwk) (values (gethash name jwk)))
        ((listp jwk)
         (loop for entry in jwk
               when (and (consp entry) (stringp (car entry)) (string= (car entry) name))
                 return (cdr entry)))
        (t nil)))

(defun %jwk-string (jwk name)
  (let ((value (%jwk-member jwk name)))
    (cond ((stringp value) value)
          ((null value) (%jwk-fail name 'crypto-jwk-error "missing"))
          (t (%jwk-fail name 'crypto-jwk-error "not a string")))))

(defun %jwk-octets (jwk name)
  "Octets of base64url member NAME (no padding, not empty)."
  (let ((text (%jwk-string jwk name)))
    (when (or (zerop (length text)) (find #\= text))
      (%jwk-fail name 'crypto-jwk-error "not base64url without padding"))
    (handler-case (%octets (stack-encoding:decode text :encoding :base64url))
      (error (e)
        (error 'crypto-jwk-error :member name :cause e :message "not base64url")))))

(defun %jwk-rsa (jwk)
  (let ((n (%octets-int (%jwk-octets jwk "n")))
        (e (%octets-int (%jwk-octets jwk "e"))))
    (unless (and (oddp n) (> n 1) (<= (integer-length n) *jwk-max-rsa-bits*))
      (%jwk-fail "n" 'crypto-jwk-error "not an RSA modulus"))
    (unless (and (oddp e) (> e 1) (< e n))
      (%jwk-fail "e" 'crypto-jwk-error "not an RSA public exponent"))
    (make-public-key :rsa :n n :e e)))

(defun %jwk-ec (jwk)
  (let* ((crv (%jwk-string jwk "crv"))
         (entry (assoc crv +jwk-ec-curves+ :test #'string=)))
    (unless entry
      (%jwk-fail "crv" 'crypto-jwk-unsupported "EC curve not supported"))
    (destructuring-bind (curve p a b) (rest entry)
      (let ((size (%curve-octets curve))
            (xo (%jwk-octets jwk "x"))
            (yo (%jwk-octets jwk "y")))
        ;; RFC 7518 6.2.1.2 / 6.2.1.3: full length, leading zeros kept
        (unless (= (length xo) size)
          (%jwk-fail "x" 'crypto-jwk-error "must be ~d octets for ~a" size crv))
        (unless (= (length yo) size)
          (%jwk-fail "y" 'crypto-jwk-error "must be ~d octets for ~a" size crv))
        (let ((x (%octets-int xo)) (y (%octets-int yo)))
          (unless (and (< x p) (< y p)
                       (= (mod (* y y) p) (mod (+ (* x x x) (* a x) b) p)))
            (%jwk-fail nil 'crypto-jwk-error "point is not on ~a" crv)))
        (make-public-key :ec :curve curve
                             :point (concatenate '(simple-array (unsigned-byte 8) (*))
                                                 #(4) xo yo))))))

(defun %jwk-okp (jwk)
  (let* ((crv (%jwk-string jwk "crv"))
         (entry (assoc crv +jwk-okp-curves+ :test #'string=)))
    (unless entry
      (%jwk-fail "crv" 'crypto-jwk-unsupported "OKP curve not supported"))
    (destructuring-bind (algorithm size) (rest entry)
      (let ((x (%jwk-octets jwk "x")))
        (unless (= (length x) size)
          (%jwk-fail "x" 'crypto-jwk-error "must be ~d octets for ~a" size crv))
        (make-public-key algorithm :public x)))))

(defun jwk-public-key (jwk)
  "PUBLIC-KEY from JWK, a JSON Web Key (RFC 7517) as json-protocol decodes a JSON
object: a hash-table or an alist with string keys.

kty \"RSA\" (n, e), \"EC\" (crv P-256 / P-384 / P-521 / secp256k1, x, y: full
length, the point must be on the curve) and \"OKP\" (crv Ed25519 / Ed448 /
X25519 / X448, x). Members are base64url without padding. Private members (d,
p, q, ...) and use / key_ops / alg / kid are ignored: the result is always the
public key. Selecting a key from a JWKS (by kid, use, alg) is the caller's job.

Signals CRYPTO-JWK-UNSUPPORTED (also a CRYPTO-UNSUPPORTED) for another kty or
crv, and CRYPTO-JWK-ERROR (a CRYPTO-FORMAT-ERROR) for a malformed JWK;
CRYPTO-JWK-ERROR-MEMBER names the member at fault."
  (unless (or (hash-table-p jwk) (and (listp jwk) (every #'consp jwk)))
    (%jwk-fail nil 'crypto-jwk-error "a JWK is a hash-table or an alist, got a ~a"
               (type-of jwk)))
  (let ((kty (%jwk-string jwk "kty")))
    (cond ((string= kty "RSA") (%jwk-rsa jwk))
          ((string= kty "EC") (%jwk-ec jwk))
          ((string= kty "OKP") (%jwk-okp jwk))
          (t (%jwk-fail "kty" 'crypto-jwk-unsupported "key type not supported")))))
