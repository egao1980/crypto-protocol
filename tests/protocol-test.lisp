(in-package #:crypto-protocol/tests)

;;; Protocol-only tests (no backend). Backend conformance lives in
;;; egao1980/crypto-backend-ironclad.

(deftest no-backend-signals
  (let ((crypto-protocol:*crypto-backend* nil))
    (ok (signals (crypto-protocol:digest #(1 2 3) :algorithm :sha384)
                 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm :ed25519 :key #(1))
                 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:verify #(1) #(2) :algorithm :ed25519 :key #(1))
                 'crypto-protocol:crypto-error))))

(deftest sign-requires-algorithm-and-key
  (let ((crypto-protocol:*crypto-backend* (make-instance 'crypto-protocol:crypto-backend)))
    (ok (signals (crypto-protocol:sign #(1 2 3) :key #(1))
                 'crypto-protocol:crypto-key-error))
    (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm :ed25519)
                 'crypto-protocol:crypto-key-error))
    (ok (signals (crypto-protocol:sign #(1 2 3) :algorithm :ed25519 :key #(1))
                 'crypto-protocol:crypto-unsupported))))

(deftest seal-key-length
  (let ((crypto-protocol:*crypto-backend* nil)
        (pt (make-array 4 :element-type '(unsigned-byte 8) :initial-element 0))
        (short (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
    (ok (signals (crypto-protocol:seal pt :key short)
                 'crypto-protocol:crypto-key-error))))

(deftest seal-requires-key
  ;; #34: a forgotten or NIL key must not seal under a random, discarded key
  (let ((crypto-protocol:*crypto-backend* (make-instance 'crypto-protocol:crypto-backend)))
    (ok (signals (crypto-protocol:seal #(1 2 3)) 'crypto-protocol:crypto-key-error))
    (ok (signals (crypto-protocol:seal #(1 2 3) :key nil) 'crypto-protocol:crypto-key-error))))

;;; #36: the 16-octet tag rule holds for every backend. TAG-BLIND-BACKEND
;;; checks no tag at all (as Ironclad's GCM with a short tag): the protocol
;;; must refuse a tag of the wrong length before the backend sees it.

(defclass tag-blind-backend (crypto-protocol:crypto-backend) ())

(defmethod crypto-protocol:backend-aead-decrypt ((b tag-blind-backend) algorithm key ciphertext
                                                 &key nonce tag aad)
  (declare (ignore algorithm key nonce tag aad))
  ciphertext)

(defun %octets-of (n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element 1))

(deftest aead-decrypt-tag-length
  (let ((crypto-protocol:*crypto-backend* (make-instance 'tag-blind-backend))
        (key (%octets-of 32))
        (nonce (%octets-of 12))
        (ct (%octets-of 5)))
    (dolist (n '(0 1 8 12 15 17 32))
      (ok (signals (crypto-protocol:aead-decrypt ct :key key :nonce nonce :tag (%octets-of n))
                   'crypto-protocol:crypto-authentication-error)
          (format nil "aead-decrypt, ~d-octet tag" n))
      (ok (signals (crypto-protocol:backend-aead-decrypt crypto-protocol:*crypto-backend* :aes-gcm
                                                         key ct :nonce nonce :tag (%octets-of n))
                   'crypto-protocol:crypto-authentication-error)
          (format nil "backend-aead-decrypt, ~d-octet tag" n)))
    (ok (signals (crypto-protocol:aead-decrypt ct :key key :nonce nonce)
                 'crypto-protocol:crypto-authentication-error)
        "no tag")
    (ok (equalp ct (crypto-protocol:aead-decrypt ct :key key :nonce nonce :tag (%octets-of 16)))
        "16 octets reach the backend")))

(deftest unpack-bad-magic
  (let ((bad (make-array 40 :element-type '(unsigned-byte 8) :initial-element 0)))
    (ok (signals (crypto-protocol::%unpack-sealed bad)
                 'crypto-protocol:crypto-authentication-error))))

(deftest pack-roundtrip-shape
  (let* ((nonce (make-array 12 :element-type '(unsigned-byte 8) :initial-element 1))
         (ct (make-array 5 :element-type '(unsigned-byte 8) :initial-element 2))
         (tag (make-array 16 :element-type '(unsigned-byte 8) :initial-element 3))
         (blob (crypto-protocol::%pack-sealed nonce ct tag)))
    (ok (equalp (subseq blob 0 7) crypto-protocol:+seal-magic+))
    (multiple-value-bind (n c t*) (crypto-protocol::%unpack-sealed blob)
      (ok (equalp n nonce))
      (ok (equalp c ct))
      (ok (equalp t* tag)))))
