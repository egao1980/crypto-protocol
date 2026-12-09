(in-package #:crypto-protocol)

;;; RSA encryption: RSAES-OAEP (RFC 8017 7.1.1) with MGF1. The default method
;;; is pure Lisp over BACKEND-DIGEST, so it works with no backend (built-in
;;; SHA-1 / SHA-256 / SHA-512); a backend may specialize it.

(defgeneric backend-rsa-encrypt (backend public-key plaintext &key padding hash label)
  (:documentation "RSA-encrypt PLAINTEXT octets to PUBLIC-KEY (an :rsa key).
PADDING :oaep; HASH (also the MGF1 hash) e.g. :sha256 or :sha1; LABEL octets.
→ ciphertext octets, as long as the modulus."))

(defun %rsa-public-numbers (key)
  "→ (values n e) of the :rsa PUBLIC-KEY."
  (unless (and (typep key 'public-key) (eq (key-algorithm key) :rsa))
    (error 'crypto-key-error
           :message (format nil "RSA encryption needs an :rsa public key, got ~s" key)))
  (let ((v (with-untrusted-input () (%rsa-public-value (%spki-key-octets key)))))
    (values (getf v :modulus) (getf v :public-exponent))))

(defun %mod-expt (base exponent modulus)
  (let ((result 1) (b (mod base modulus)))
    (loop for i below (integer-length exponent)
          do (when (logbitp i exponent)
               (setf result (mod (* result b) modulus)))
             (setf b (mod (* b b) modulus)))
    result))

(defun %mgf1 (backend hash seed length)
  "MGF1 (RFC 8017 B.2.1) → LENGTH octets."
  (let ((out (make-array length :element-type '(unsigned-byte 8)))
        (pos 0))
    (loop for counter from 0
          while (< pos length)
          do (let ((block (backend-digest backend hash
                                          (%bytes seed (%int-octets counter 4)))))
               (replace out block :start1 pos)
               (incf pos (length block))))
    out))

(defun %xor-into (target mask)
  (dotimes (i (length target) target)
    (setf (aref target i) (logxor (aref target i) (aref mask i)))))

(defun %oaep-encode (backend hash message label k seed)
  "EME-OAEP encoding (RFC 8017 7.1.1 step 2) of MESSAGE into K octets."
  (let* ((lhash (backend-digest backend hash label))
         (hlen (length lhash))
         (mlen (length message)))
    (when (> mlen (- k (* 2 hlen) 2))
      (error 'crypto-error
             :message (format nil "message of ~d octets too long for RSA-OAEP-~a with a ~d-bit key"
                              mlen hash (* 8 k))))
    (let ((db (make-array (- k hlen 1) :element-type '(unsigned-byte 8) :initial-element 0)))
      (replace db lhash)
      (setf (aref db (- k hlen 2 mlen)) 1)
      (replace db message :start1 (- k hlen 1 mlen))
      (let* ((masked-db (%xor-into db (%mgf1 backend hash seed (- k hlen 1))))
             (masked-seed (%xor-into (copy-seq seed) (%mgf1 backend hash masked-db hlen)))
             (em (make-array k :element-type '(unsigned-byte 8) :initial-element 0)))
        (replace em masked-seed :start1 1)
        (replace em masked-db :start1 (1+ hlen))
        em))))

(defun %random-octets (backend n)
  (if backend (backend-random-bytes backend n) (generate-key :nbytes n)))

(defmethod backend-rsa-encrypt (backend public-key plaintext
                                &key (padding :oaep) (hash :sha256) (label #()))
  (unless (eq padding :oaep)
    (error 'crypto-unsupported :message (format nil "RSA padding ~s" padding)))
  (multiple-value-bind (n e) (%rsa-public-numbers public-key)
    (let* ((k (ceiling (integer-length n) 8))
           (hlen (length (backend-digest backend hash #())))
           (em (%oaep-encode backend hash (%octets plaintext) (%octets label) k
                             (%random-octets backend hlen))))
      (%int-octets (%mod-expt (%octets-int em) e n) k))))

(defun rsa-encrypt (plaintext public-key &key (padding :oaep) (hash :sha256) (label #())
                                          (backend *crypto-backend*))
  "RSA-encrypt PLAINTEXT octets to the :rsa PUBLIC-KEY.
PADDING :oaep (RSAES-OAEP, RFC 8017) with HASH as both the OAEP and the MGF1
hash: :sha256 (default), :sha1 for interop (MySQL caching_sha2_password),
:sha512. With no backend the built-in pure-Lisp code runs; the random seed
then needs a CSPRNG (secrets-protocol or Ironclad loaded). → ciphertext
octets as long as the modulus."
  (backend-rsa-encrypt backend public-key plaintext
                       :padding padding :hash hash :label label))
