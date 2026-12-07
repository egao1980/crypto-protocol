(in-package #:crypto-protocol)

;;; Backend math for key files, certificates and PKCS#12. crypto-protocol
;;; parses and builds the formats; a backend only does these primitives (plus
;;; BACKEND-DIGEST / BACKEND-HMAC / BACKEND-SIGN / BACKEND-VERIFY).

(defgeneric backend-random-bytes (backend n)
  (:documentation "N octets from a CSPRNG (salts, IVs, serial numbers)."))

(defgeneric backend-pbkdf2 (backend hash password salt iterations length)
  (:documentation "PBKDF2 (RFC 8018) with HMAC-HASH. PASSWORD and SALT are
octets. → LENGTH octets."))

(defgeneric backend-cbc-encrypt (backend cipher key iv plaintext)
  (:documentation "CBC encrypt with PKCS#7 padding. CIPHER :aes-128-cbc,
:aes-192-cbc, :aes-256-cbc or :des-ede3-cbc. → ciphertext octets."))

(defgeneric backend-cbc-decrypt (backend cipher key iv ciphertext)
  (:documentation "Inverse of BACKEND-CBC-ENCRYPT. Bad padding signals
CRYPTO-AUTHENTICATION-ERROR."))

(defgeneric backend-pkcs12-kdf (backend hash password salt id iterations length)
  (:documentation "PKCS#12 key derivation (RFC 7292 appendix B.2). PASSWORD is
the BMPString octets with the two zero octets at the end (or empty). ID 1:
key, 2: IV, 3: MAC key. The default method composes BACKEND-DIGEST."))

(defgeneric backend-derive-public-key (backend private-key)
  (:documentation "→ PUBLIC-KEY for PRIVATE-KEY, for key types whose PKCS#8 does
not carry the public half (Ed25519 seeds, EC keys without the point, ML-DSA
seeds)."))

(defmethod backend-random-bytes ((b crypto-backend) n)
  (generate-key :nbytes n))

(defmethod backend-pbkdf2 ((b crypto-backend) hash password salt iterations length)
  (declare (ignore password salt iterations length))
  (error 'crypto-unsupported
         :message (format nil "PBKDF2-~a is not in this backend" hash)))

(defmethod backend-cbc-encrypt ((b crypto-backend) cipher key iv plaintext)
  (declare (ignore key iv plaintext))
  (error 'crypto-unsupported :message (format nil "~s is not in this backend" cipher)))

(defmethod backend-cbc-decrypt ((b crypto-backend) cipher key iv ciphertext)
  (declare (ignore key iv ciphertext))
  (error 'crypto-unsupported :message (format nil "~s is not in this backend" cipher)))

(defmethod backend-derive-public-key ((b crypto-backend) private-key)
  (%unsupported-key "public key derivation" private-key))

(defun %hash-sizes (hash)
  "→ (values output-octets block-octets) for HASH."
  (ecase hash
    (:sha1 (values 20 64))
    (:sha224 (values 28 64))
    (:sha256 (values 32 64))
    (:sha384 (values 48 128))
    (:sha512 (values 64 128))))

(defun %repeat-to (octets n)
  "OCTETS repeated to N octets (empty stays empty)."
  (let ((out (make-array n :element-type '(unsigned-byte 8))))
    (if (zerop (length octets))
        (make-array 0 :element-type '(unsigned-byte 8))
        (dotimes (i n out)
          (setf (aref out i) (aref octets (mod i (length octets))))))))

(defmethod backend-pkcs12-kdf ((b crypto-backend) hash password salt id iterations length)
  (multiple-value-bind (u v) (%hash-sizes hash)
    (declare (ignore u))
    (let* ((d (make-array v :element-type '(unsigned-byte 8) :initial-element id))
           (s (%repeat-to salt (* v (ceiling (length salt) v))))
           (p (%repeat-to password (* v (ceiling (length password) v))))
           (i (concatenate '(simple-array (unsigned-byte 8) (*)) s p))
           (out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                              :fill-pointer 0)))
      (loop
        (let ((a (backend-digest b hash (concatenate '(simple-array (unsigned-byte 8) (*))
                                                     d i))))
          (loop repeat (1- iterations)
                do (setf a (backend-digest b hash a)))
          (loop for x across a do (vector-push-extend x out))
          (when (>= (length out) length)
            (return (coerce (subseq out 0 length) '(simple-array (unsigned-byte 8) (*)))))
          ;; I_j = (I_j + B + 1) mod 2^(8v), B = A repeated to v octets
          (let ((bb (%repeat-to a v)))
            (loop for start from 0 below (length i) by v
                  do (let ((carry 1))
                       (loop for k from (1- v) downto 0
                             do (let ((sum (+ (aref i (+ start k)) (aref bb k) carry)))
                                  (setf (aref i (+ start k)) (ldb (byte 8 0) sum)
                                        carry (ash sum -8))))))))))))
