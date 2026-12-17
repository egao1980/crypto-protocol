(in-package #:crypto-protocol/tests)

;;; JWK (RFC 7517 / 7518 / 8037) → PUBLIC-KEY. tests/fixtures/jwk/gen.py froze
;;; the inputs (RFC vectors plus generated P-384, secp256k1, Ed448 keys) and
;;; the SubjectPublicKeyInfo PyCA builds for each; tests/java/run.sh jwk wrote
;;; what the JDK + Bouncy Castle build (java-gold.sexp, checked in CI).

(defun %jwk-alist (pairs) (copy-alist pairs))

(defun %jwk-table (pairs)
  (let ((h (make-hash-table :test #'equal)))
    (loop for (k . v) in pairs do (setf (gethash k h) v))
    h))

(defun %jwk-gold-spki (gold name)
  (second (assoc name gold :test #'string=)))

(deftest jwk-public-key-matches-java-and-pyca
  (let ((inputs (read-gold "jwk/inputs.sexp"))
        (java (read-gold "jwk/java-gold.sexp"))
        (pyca (read-gold "jwk/pyca-gold.sexp"))
        (agree 0))
    (ok (= 10 (length inputs)))
    (loop for (name pairs) in inputs
          for want = (%jwk-gold-spki java name)
          do (ok (equal want (%jwk-gold-spki pyca name)) (format nil "~a: Java = PyCA" name))
             (dolist (jwk (list (%jwk-alist pairs) (%jwk-table pairs)))
               (let ((key (crypto-protocol:jwk-public-key jwk)))
                 (ok (typep key 'crypto-protocol:public-key) name)
                 (when (equal want (hex (crypto-protocol:key-der key)))
                   (incf agree)))))
    (ok (= agree (* 2 (length inputs))) (format nil "~d of ~d agree with Java" agree (* 2 (length inputs))))))

(deftest jwk-public-key-components
  (let* ((inputs (read-gold "jwk/inputs.sexp"))
         (rsa (crypto-protocol:jwk-public-key (second (assoc "rfc7517-a1-rsa" inputs :test #'string=))))
         (ec (crypto-protocol:jwk-public-key (second (assoc "rfc7517-a1-ec-p256" inputs :test #'string=))))
         (ed (crypto-protocol:jwk-public-key (second (assoc "rfc8037-a2-ed25519" inputs :test #'string=)))))
    (ok (eq :rsa (crypto-protocol:key-algorithm rsa)))
    (ok (= 65537 (getf (crypto-protocol:key-components rsa) :e)))
    (ok (= 2048 (integer-length (getf (crypto-protocol:key-components rsa) :n))))
    (ok (eq :ec (crypto-protocol:key-algorithm ec)))
    (ok (eq :p-256 (getf (crypto-protocol:key-components ec) :curve)))
    (ok (eq :ed25519 (crypto-protocol:key-algorithm ed)))
    (ok (equal "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
               (hex (getf (crypto-protocol:key-components ed) :public)))
        "RFC 8037 A.1 public key octets")
    ;; round trip through MAKE-PUBLIC-KEY
    (let ((c (crypto-protocol:key-components ec)))
      (ok (equalp (crypto-protocol:key-der ec)
                  (crypto-protocol:key-der
                   (crypto-protocol:make-public-key :ec :curve (getf c :curve) :point (getf c :point))))))))

(defparameter +jwk-ed25519+
  '(("kty" . "OKP") ("crv" . "Ed25519") ("x" . "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")))

(defparameter +jwk-p256+
  '(("kty" . "EC") ("crv" . "P-256")
    ("x" . "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4")
    ("y" . "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM")))

(defun %jwk-with (base &rest pairs)
  "BASE with members PAIRS (name value ...) set; value :remove drops it."
  (let ((out (copy-alist base)))
    (loop for (k v) on pairs by #'cddr
          do (setf out (remove k out :key #'car :test #'string=))
             (unless (eq v :remove) (push (cons k v) out)))
    out))

(defun %jwk-error-member (jwk)
  (handler-case (progn (crypto-protocol:jwk-public-key jwk) :no-error)
    (crypto-protocol:crypto-jwk-error (e) (crypto-protocol:crypto-jwk-error-member e))))

(deftest jwk-public-key-refuses-bad-input
  ;; not a JWK at all
  (ok (signals (crypto-protocol:jwk-public-key "{}") 'crypto-protocol:crypto-jwk-error))
  (ok (signals (crypto-protocol:jwk-public-key 42) 'crypto-protocol:crypto-jwk-error))
  ;; kty: missing, unsupported (also CRYPTO-UNSUPPORTED), not a string
  (ok (equal "kty" (%jwk-error-member (%jwk-with +jwk-ed25519+ "kty" :remove))))
  (ok (signals (crypto-protocol:jwk-public-key '(("kty" . "oct") ("k" . "AAAA")))
               'crypto-protocol:crypto-unsupported))
  (ok (equal "kty" (%jwk-error-member (%jwk-with +jwk-ed25519+ "kty" 1))))
  ;; crv unknown
  (ok (signals (crypto-protocol:jwk-public-key (%jwk-with +jwk-ed25519+ "crv" "Ed1"))
               'crypto-protocol:crypto-unsupported))
  (ok (signals (crypto-protocol:jwk-public-key (%jwk-with +jwk-p256+ "crv" "P-192"))
               'crypto-protocol:crypto-unsupported))
  (ok (equal "crv" (%jwk-error-member (%jwk-with +jwk-p256+ "crv" :remove))))
  ;; members missing, not base64url, padded, wrong length
  (ok (equal "x" (%jwk-error-member (%jwk-with +jwk-ed25519+ "x" :remove))))
  (ok (equal "y" (%jwk-error-member (%jwk-with +jwk-p256+ "y" :remove))))
  (ok (equal "x" (%jwk-error-member (%jwk-with +jwk-ed25519+ "x" "11qY+YKx"))))
  (ok (equal "x" (%jwk-error-member (%jwk-with +jwk-ed25519+ "x" "AAAA=="))))
  (ok (equal "x" (%jwk-error-member (%jwk-with +jwk-ed25519+ "x" ""))))
  (ok (equal "x" (%jwk-error-member (%jwk-with +jwk-ed25519+ "x" "AAAA"))) "short Ed25519 key")
  (ok (equal "x" (%jwk-error-member
                  (%jwk-with +jwk-p256+ "x" "AKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"
                                       "x" "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D")))
      "EC coordinate shorter than the curve size (RFC 7518 6.2.1.2)")
  ;; EC point not on the curve (invalid-curve input)
  (ok (signals (crypto-protocol:jwk-public-key
                (%jwk-with +jwk-p256+ "y" "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyQ"))
               'crypto-protocol:crypto-jwk-error))
  ;; RSA: e even or 1, n even
  (ok (equal "e" (%jwk-error-member '(("kty" . "RSA") ("n" . "AQAB") ("e" . "AQ")))))
  (ok (equal "e" (%jwk-error-member '(("kty" . "RSA") ("n" . "AQAB") ("e" . "Ag")))))
  (ok (equal "n" (%jwk-error-member '(("kty" . "RSA") ("n" . "AQAC") ("e" . "AQAB")))))
  ;; every refusal is a CRYPTO-FORMAT-ERROR too
  (ok (signals (crypto-protocol:jwk-public-key (%jwk-with +jwk-ed25519+ "x" :remove))
               'crypto-protocol:crypto-format-error)))

(deftest jwk-public-key-ignores-private-and-extra-members
  (let ((pub (crypto-protocol:jwk-public-key +jwk-ed25519+))
        (priv (crypto-protocol:jwk-public-key
               (%jwk-with +jwk-ed25519+ "d" "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
                                        "use" "sig" "kid" "k1" "alg" "EdDSA"))))
    (ok (typep priv 'crypto-protocol:public-key))
    (ok (equalp (crypto-protocol:key-der pub) (crypto-protocol:key-der priv)))))

(deftest jwk-error-report-shows-no-member-values
  (let* ((x "11qY+YKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
         (c (handler-case (crypto-protocol:jwk-public-key (%jwk-with +jwk-ed25519+ "x" x))
              (crypto-protocol:crypto-jwk-error (e) e))))
    (ok c)
    (ok (not (search x (princ-to-string c))))))
