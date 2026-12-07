(in-package #:crypto-protocol)

;;; Post-quantum key encapsulation (FIPS 203 ML-KEM + the X25519 hybrid).
;;; Shape: PyCA cryptography mlkem (encapsulate → shared secret + ciphertext),
;;; OpenSSL 3.5 EVP_PKEY_encapsulate. PQ signatures (ML-DSA, SLH-DSA) go
;;; through SIGN / VERIFY / GENERATE-KEY-PAIR with their algorithm names.

(defgeneric backend-generate-kem-key-pair (backend algorithm &key)
  (:documentation "→ (values private-key public-key) for KEM ALGORITHM."))

(defgeneric backend-kem-encapsulate (backend algorithm public-key &key)
  (:documentation "→ (values shared-secret ciphertext) for PUBLIC-KEY."))

(defgeneric backend-kem-decapsulate (backend algorithm private-key ciphertext &key)
  (:documentation "→ shared-secret octets. A wrong CIPHERTEXT of the right size
gives a different secret (ML-KEM implicit rejection), not an error."))

(defmethod backend-generate-kem-key-pair ((b crypto-backend) algorithm &key)
  (error 'crypto-unsupported
         :message (format nil "~s key generation is not in this backend" algorithm)))

(defmethod backend-kem-encapsulate ((b crypto-backend) algorithm public-key &key)
  (declare (ignore public-key))
  (error 'crypto-unsupported
         :message (format nil "~s encapsulation is not in this backend" algorithm)))

(defmethod backend-kem-decapsulate ((b crypto-backend) algorithm private-key ciphertext &key)
  (declare (ignore private-key ciphertext))
  (error 'crypto-unsupported
         :message (format nil "~s decapsulation is not in this backend" algorithm)))

(defun %kem-algorithm (algorithm key)
  (let ((algorithm (or algorithm
                       (if (typep key 'crypto-key)
                           (key-algorithm key)
                           (error 'crypto-key-error
                                  :message "KEM with a raw key requires :algorithm")))))
    (unless (kem-algorithm-p algorithm)
      (error 'crypto-unsupported
             :message (format nil "~s is not a KEM (one of ~{~s~^ ~})"
                              algorithm +kem-algorithms+)))
    algorithm))

(defun generate-kem-key-pair (algorithm &key (backend *crypto-backend*))
  "→ (values private-key public-key) for ALGORITHM, one of +KEM-ALGORITHMS+.
*DEFAULT-KEM-ALGORITHM* (:x25519-ml-kem-768) is the recommended one."
  (let ((backend (%ensure-backend backend)))
    (backend-generate-kem-key-pair backend (%kem-algorithm algorithm nil))))

(defun kem-encapsulate (public-key &key algorithm (backend *crypto-backend*))
  "→ (values shared-secret ciphertext). Send CIPHERTEXT to the key's owner;
KEM-DECAPSULATE gives them the same SHARED-SECRET. ALGORITHM defaults to the key's."
  (let ((backend (%ensure-backend backend)))
    (backend-kem-encapsulate backend (%kem-algorithm algorithm public-key) public-key)))

(defun kem-decapsulate (private-key ciphertext &key algorithm (backend *crypto-backend*))
  "→ shared-secret octets for CIPHERTEXT from KEM-ENCAPSULATE."
  (let ((backend (%ensure-backend backend)))
    (backend-kem-decapsulate backend (%kem-algorithm algorithm private-key)
                             private-key (%octets ciphertext))))
