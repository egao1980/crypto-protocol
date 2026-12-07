(in-package #:crypto-protocol)

;;; Algorithm defaults for new keys (2026-12). Reasoning and sources:
;;; cl-stack docs/capabilities/crypto.md "Algorithm defaults (2026-12)".
;;; Symmetric defaults (AES-256-GCM seal, SHA-256, HMAC-SHA256) are unchanged.

(defvar *default-ec-curve* :p-384
  "Curve for new :ec keys when the caller names none (CNSA 1.0 interim choice).")

(defvar *default-rsa-bits* 3072
  "Size of new RSA keys when the caller names none.")

(defvar *minimum-rsa-bits* 2048
  "New RSA keys below this signal CRYPTO-WEAK-KEY.")

(defvar *default-kem-algorithm* :x25519-ml-kem-768
  "Recommended KEM: the hybrid that TLS uses by default (X25519MLKEM768).")

(defvar *default-pq-signature-algorithm* :ml-dsa-65
  "Recommended post-quantum signature (FIPS 204).")

(defparameter +kem-algorithms+
  '(:ml-kem-512 :ml-kem-768 :ml-kem-1024 :x25519-ml-kem-768)
  "KEMs of the protocol: ML-KEM (FIPS 203) and the X25519 + ML-KEM-768 hybrid.")

(defparameter +ml-dsa-algorithms+ '(:ml-dsa-44 :ml-dsa-65 :ml-dsa-87)
  "ML-DSA (FIPS 204) parameter sets.")

(defparameter +slh-dsa-algorithms+
  '(:slh-dsa-sha2-128s :slh-dsa-sha2-128f :slh-dsa-sha2-192s :slh-dsa-sha2-192f
    :slh-dsa-sha2-256s :slh-dsa-sha2-256f
    :slh-dsa-shake-128s :slh-dsa-shake-128f :slh-dsa-shake-192s :slh-dsa-shake-192f
    :slh-dsa-shake-256s :slh-dsa-shake-256f)
  "SLH-DSA (FIPS 205) parameter sets: hash-based, the conservative hedge.")

(defun kem-algorithm-p (algorithm)
  (and (member algorithm +kem-algorithms+) t))

(defun pq-signature-algorithm-p (algorithm)
  (and (or (member algorithm +ml-dsa-algorithms+)
           (member algorithm +slh-dsa-algorithms+))
       t))

(defparameter +rsa-key-algorithms+
  '(:rsa :rsa-pss :rsa-pss-sha256 :rsa-pkcs1-sha256 :ps256 :rs256)
  "Algorithm names that make an RSA key in GENERATE-KEY-PAIR.")

(defun %check-rsa-bits (algorithm bits)
  "BITS, or what the caller picks through the CRYPTO-WEAK-KEY restarts."
  (loop
    (unless (and (integerp bits) (< bits *minimum-rsa-bits*))
      (return bits))
    (restart-case (error 'crypto-weak-key :algorithm algorithm :bits bits
                                          :minimum *minimum-rsa-bits*)
      (continue ()
        :report "Make the weak key anyway."
        (return bits))
      (use-value (new-bits)
        :report "Use another key size."
        :interactive (lambda ()
                       (format *query-io* "RSA bits: ")
                       (force-output *query-io*)
                       (list (parse-integer (read-line *query-io*))))
        (setf bits new-bits)))))

(defun %key-pair-options (algorithm options)
  "OPTIONS with the default size or curve for ALGORITHM filled in."
  (cond ((member algorithm +rsa-key-algorithms+)
         (let ((bits (%check-rsa-bits algorithm (getf options :bits *default-rsa-bits*))))
           (list* :bits bits (loop for (k v) on options by #'cddr
                                   unless (eq k :bits) append (list k v)))))
        ((and (member algorithm '(:ec :ecdsa)) (not (getf options :curve)))
         (list* :curve *default-ec-curve* options))
        (t options)))

(defun %unsupported-key (what key)
  (error 'crypto-unsupported
         :message (format nil "no ~a for ~s~@[ ~s~] keys"
                          what (key-algorithm key) (key-curve key))))

(defun signature-algorithm-for-key (key)
  "The signature algorithm SIGN uses for KEY (a PRIVATE-KEY or PUBLIC-KEY) when
none is given: ECDSA with the hash that matches the curve, RSA-PSS-SHA256,
EdDSA, or the key's own ML-DSA / SLH-DSA parameter set."
  (let ((algorithm (key-algorithm key)))
    (cond ((eq algorithm :ec)
           (case (key-curve key)
             (:p-256 :ecdsa-p256-sha256)
             (:p-384 :ecdsa-p384-sha384)
             (:p-521 :ecdsa-p521-sha512)
             (t (%unsupported-key "signature algorithm" key))))
          ((member algorithm '(:rsa :rsa-pss)) :rsa-pss-sha256)
          ((member algorithm '(:ed25519 :ed448)) algorithm)
          ((pq-signature-algorithm-p algorithm) algorithm)
          (t (%unsupported-key "signature algorithm" key)))))

(defun certificate-hash-for-key (key)
  "Certificate signature hash matching signing KEY: :sha384 for P-384, :sha512
for P-521, :sha256 otherwise (ignored by EdDSA, ML-DSA and SLH-DSA keys)."
  (if (eq (key-algorithm key) :ec)
      (case (key-curve key)
        (:p-384 :sha384)
        (:p-521 :sha512)
        (t :sha256))
      :sha256))

(defun %sign-algorithm (who algorithm key)
  (cond (algorithm algorithm)
        ((typep key 'crypto-key) (signature-algorithm-for-key key))
        (t (error 'crypto-key-error
                  :message (format nil "~a requires :algorithm for a raw key" who)))))
