(in-package #:crypto-protocol/tests)

;;; RSA-OAEP encrypt (crypto-protocol#29). Fixture: a 1024-bit openssl key
;;; (public PEM + private exponent hex). Each ciphertext is decrypted with the
;;; private exponent; the recovered encoded message must be the EME-OAEP
;;; encoding of the plaintext under the recovered seed (RFC 8017 7.1.2).
;;; Cross-checked once against openssl pkeyutl and JCA OAEPPadding (SHA-1 and
;;; SHA-256, 2048-bit key): both decrypted the Lisp ciphertexts.
;;; RSA-ENCRYPT is written with :: because on the ABCL CI leg the cl-repo
;;; client's crypto-protocol 0.7.1 shares the image and ABCL's DEFPACKAGE keeps
;;; its old export list (cl-repository#384).

(defun %oaep-key ()
  (crypto-protocol:load-public-key (uiop:read-file-string (fixture "rsa-oaep/public.pem"))
                                   :backend nil))

(defun %oaep-d ()
  (hexint (string-trim '(#\Space #\Newline)
                       (uiop:read-file-string (fixture "rsa-oaep/private-exponent.hex")))))

(defun %octs (string)
  (coerce (map 'vector #'char-code string) '(vector (unsigned-byte 8))))

(defun %oaep-decodes-to-p (ciphertext plaintext hash)
  "Decrypt CIPHERTEXT, unmask the seed, re-encode PLAINTEXT with it: same EM?"
  (multiple-value-bind (n e) (crypto-protocol::%rsa-public-numbers (%oaep-key))
    (declare (ignore e))
    (let* ((k (ceiling (integer-length n) 8))
           (em (crypto-protocol::%int-octets
                (crypto-protocol::%mod-expt (crypto-protocol::%octets-int ciphertext) (%oaep-d) n)
                k))
           (hlen (length (crypto-protocol:digest #() :algorithm hash :backend nil)))
           (masked-seed (subseq em 1 (1+ hlen)))
           (masked-db (subseq em (1+ hlen)))
           (seed (crypto-protocol::%xor-into
                  (copy-seq masked-seed)
                  (crypto-protocol::%mgf1 nil hash masked-db hlen))))
      (and (zerop (aref em 0))
           (equalp em (crypto-protocol::%oaep-encode nil hash plaintext #() k seed))))))

(deftest-parametrize oaep-fixed-seed-round-trip
    ((hash) (:sha1) (:sha256))
  (multiple-value-bind (n e) (crypto-protocol::%rsa-public-numbers (%oaep-key))
    (let* ((k (ceiling (integer-length n) 8))
           (pt (%octs "hunter2"))
           (hlen (length (crypto-protocol:digest #() :algorithm hash :backend nil)))
           (seed (make-array hlen :element-type '(unsigned-byte 8) :initial-element 7))
           (em (crypto-protocol::%oaep-encode nil hash pt #() k seed))
           (ct (crypto-protocol::%int-octets
                (crypto-protocol::%mod-expt (crypto-protocol::%octets-int em) e n) k)))
      (ok (= 128 k))
      (ok (%oaep-decodes-to-p ct pt hash))
      (ok (not (%oaep-decodes-to-p ct (%octs "hunter3") hash)) "other plaintext"))))

(deftest oaep-rsa-encrypt-end-to-end
  "Full path; the seed needs a CSPRNG (secrets-protocol / Ironclad)."
  (let ((pt (%octs "pw")))
    (handler-case
        (let ((ct (crypto-protocol::rsa-encrypt pt (%oaep-key) :hash :sha1 :backend nil)))
          (ok (= 128 (length ct)))
          (ok (%oaep-decodes-to-p ct pt :sha1)))
      (crypto-protocol:crypto-error (e)
        (ok (search "CSPRNG" (princ-to-string e)) "only a missing CSPRNG may stop it")))))

(deftest oaep-limits-and-refusals
  (let ((key (%oaep-key)))
    ;; 1024-bit, SHA-256: at most 128 - 2*32 - 2 = 62 octets
    (ok (signals (crypto-protocol::%oaep-encode nil :sha256 (make-array 63 :element-type '(unsigned-byte 8))
                                                #() 128 (make-array 32 :element-type '(unsigned-byte 8)))
                 'crypto-protocol:crypto-error))
    (ok (= 128 (length (crypto-protocol::%oaep-encode
                        nil :sha256 (make-array 62 :element-type '(unsigned-byte 8))
                        #() 128 (make-array 32 :element-type '(unsigned-byte 8))))))
    (ok (signals (crypto-protocol::rsa-encrypt (%octs "x") key :padding :pkcs1 :backend nil)
                 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol::rsa-encrypt (%octs "x") :not-a-key :backend nil)
                 'crypto-protocol:crypto-key-error))))
