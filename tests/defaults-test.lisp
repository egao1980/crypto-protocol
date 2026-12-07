(in-package #:crypto-protocol/tests)

;;; Algorithm defaults (2026-12) and the post-quantum surface, with a stub
;;; backend that records what the facade hands it.

(defclass recording-backend (crypto-protocol:crypto-backend)
  ((calls :initform nil :accessor recorded)))

(defun %last-call (backend) (first (recorded backend)))

(defmethod crypto-protocol:backend-generate-key-pair
    ((b recording-backend) algorithm &rest options &key &allow-other-keys)
  (push (list* :generate-key-pair algorithm options) (recorded b))
  (values :private :public))

(defmethod crypto-protocol:backend-sign ((b recording-backend) algorithm key message &key)
  (push (list :sign algorithm key message) (recorded b))
  (%octets* 1))

(defmethod crypto-protocol:backend-verify
    ((b recording-backend) algorithm key message signature &key)
  (push (list :verify algorithm key message signature) (recorded b))
  t)

(defmethod crypto-protocol:backend-make-certificate
    ((b recording-backend) &rest args &key &allow-other-keys)
  (push (list* :make-certificate args) (recorded b))
  :certificate)

(defmethod crypto-protocol:backend-generate-kem-key-pair
    ((b recording-backend) algorithm &key)
  (push (list :generate-kem-key-pair algorithm) (recorded b))
  (values (make-instance 'crypto-protocol:private-key :der (%octets* 1) :algorithm algorithm)
          (make-instance 'crypto-protocol:public-key :der (%octets* 2) :algorithm algorithm)))

(defmethod crypto-protocol:backend-kem-encapsulate ((b recording-backend) algorithm key &key)
  (push (list :kem-encapsulate algorithm key) (recorded b))
  (values (%octets* 7 7) (%octets* 3 3 3)))

(defmethod crypto-protocol:backend-kem-decapsulate
    ((b recording-backend) algorithm key ciphertext &key)
  (push (list :kem-decapsulate algorithm key ciphertext) (recorded b))
  (%octets* 7 7))

(defun %key (class algorithm &key size curve)
  (make-instance class :der (%octets* 48 0) :algorithm algorithm :size size :curve curve))

(defmacro with-recording ((var) &body body)
  `(let* ((,var (make-instance 'recording-backend))
          (crypto-protocol:*crypto-backend* ,var))
     ,@body))

(deftest default-values
  (ok (eq :p-384 crypto-protocol:*default-ec-curve*))
  (ok (= 3072 crypto-protocol:*default-rsa-bits*))
  (ok (= 2048 crypto-protocol:*minimum-rsa-bits*))
  (ok (eq :x25519-ml-kem-768 crypto-protocol:*default-kem-algorithm*))
  (ok (eq :ml-dsa-65 crypto-protocol:*default-pq-signature-algorithm*)))

(deftest key-pair-defaults
  (with-recording (b)
    (crypto-protocol:generate-key-pair :ec)
    (ok (equal '(:generate-key-pair :ec :curve :p-384) (%last-call b)) ":ec → P-384")
    (crypto-protocol:generate-key-pair :ec :curve :p-256)
    (ok (equal '(:generate-key-pair :ec :curve :p-256) (%last-call b)) "explicit curve kept")
    (crypto-protocol:generate-key-pair :rsa)
    (ok (equal '(:generate-key-pair :rsa :bits 3072) (%last-call b)) ":rsa → 3072")
    (crypto-protocol:generate-key-pair :rsa-pss-sha256)
    (ok (equal '(:generate-key-pair :rsa-pss-sha256 :bits 3072) (%last-call b)))
    (crypto-protocol:generate-key-pair :rsa :bits 4096)
    (ok (equal '(:generate-key-pair :rsa :bits 4096) (%last-call b)))
    (crypto-protocol:generate-key-pair :ed25519)
    (ok (equal '(:generate-key-pair :ed25519) (%last-call b)) "Ed25519 untouched")
    (crypto-protocol:generate-key-pair :ml-dsa-65)
    (ok (equal '(:generate-key-pair :ml-dsa-65) (%last-call b)) "PQ passes through")
    (let ((crypto-protocol:*default-rsa-bits* 4096)
          (crypto-protocol:*default-ec-curve* :p-521))
      (crypto-protocol:generate-key-pair :rsa)
      (ok (equal '(:generate-key-pair :rsa :bits 4096) (%last-call b)))
      (crypto-protocol:generate-key-pair :ec)
      (ok (equal '(:generate-key-pair :ec :curve :p-521) (%last-call b))))))

(deftest weak-rsa-key
  (with-recording (b)
    (ok (signals (crypto-protocol:generate-key-pair :rsa :bits 1024)
                 'crypto-protocol:crypto-weak-key))
    (ok (signals (crypto-protocol:generate-key-pair :rsa :bits 1024)
                 'crypto-protocol:crypto-key-error)
        "a CRYPTO-KEY-ERROR")
    (ok (null (recorded b)) "nothing generated")
    (let ((c (handler-case (crypto-protocol:generate-key-pair :rsa :bits 1024)
               (crypto-protocol:crypto-weak-key (c) c))))
      (ok (= 1024 (crypto-protocol:crypto-weak-key-bits c)))
      (ok (= 2048 (crypto-protocol:crypto-weak-key-minimum c))))
    (handler-bind ((crypto-protocol:crypto-weak-key #'continue))
      (crypto-protocol:generate-key-pair :rsa :bits 1024))
    (ok (equal '(:generate-key-pair :rsa :bits 1024) (%last-call b)) "CONTINUE insists")
    (handler-bind ((crypto-protocol:crypto-weak-key
                     (lambda (c) (use-value 4096 c))))
      (crypto-protocol:generate-key-pair :rsa-pss-sha256 :bits 1024))
    (ok (equal '(:generate-key-pair :rsa-pss-sha256 :bits 4096) (%last-call b))
        "USE-VALUE picks other bits")
    (let ((crypto-protocol:*minimum-rsa-bits* 1024))
      (crypto-protocol:generate-key-pair :rsa :bits 1024)
      (ok (equal '(:generate-key-pair :rsa :bits 1024) (%last-call b))
          "*minimum-rsa-bits* lowers the floor"))))

(deftest signature-algorithm-for-key
  (flet ((alg (algorithm &rest args)
           (crypto-protocol:signature-algorithm-for-key
            (apply #'%key 'crypto-protocol:private-key algorithm args))))
    (ok (eq :ecdsa-p256-sha256 (alg :ec :curve :p-256)))
    (ok (eq :ecdsa-p384-sha384 (alg :ec :curve :p-384)))
    (ok (eq :ecdsa-p521-sha512 (alg :ec :curve :p-521)))
    (ok (eq :rsa-pss-sha256 (alg :rsa :size 3072)))
    (ok (eq :ed25519 (alg :ed25519)))
    (ok (eq :ed448 (alg :ed448)))
    (ok (eq :ml-dsa-65 (alg :ml-dsa-65)))
    (ok (eq :slh-dsa-sha2-128s (alg :slh-dsa-sha2-128s)))
    (ok (signals (alg :ec :curve :secp256k1) 'crypto-protocol:crypto-unsupported))
    (ok (signals (alg :x25519) 'crypto-protocol:crypto-unsupported))))

(deftest sign-infers-algorithm-from-key
  (with-recording (b)
    (let ((sk (%key 'crypto-protocol:private-key :ec :curve :p-384))
          (pk (%key 'crypto-protocol:public-key :ml-dsa-87)))
      (crypto-protocol:sign (%octets* 1 2) :key sk)
      (ok (eq :ecdsa-p384-sha384 (second (%last-call b))))
      (crypto-protocol:verify (%octets* 1 2) (%octets* 9) :key pk)
      (ok (eq :ml-dsa-87 (second (%last-call b))))
      (crypto-protocol:sign (%octets* 1 2) :key sk :algorithm :ecdsa-p256-sha256)
      (ok (eq :ecdsa-p256-sha256 (second (%last-call b))) "explicit wins")
      (ok (signals (crypto-protocol:sign (%octets* 1) :key (%octets* 1 2 3))
                   'crypto-protocol:crypto-key-error)
          "raw octets still need :algorithm"))))

(deftest certificate-hash-matches-key
  (flet ((hash-for (algorithm &rest args)
           (crypto-protocol:certificate-hash-for-key
            (apply #'%key 'crypto-protocol:private-key algorithm args))))
    (ok (eq :sha256 (hash-for :ec :curve :p-256)))
    (ok (eq :sha384 (hash-for :ec :curve :p-384)))
    (ok (eq :sha512 (hash-for :ec :curve :p-521)))
    (ok (eq :sha256 (hash-for :rsa :size 3072))))
  (with-recording (b)
    (let ((sk (%key 'crypto-protocol:private-key :ec :curve :p-384))
          (pk (%key 'crypto-protocol:public-key :ec :curve :p-384)))
      (crypto-protocol:make-certificate :subject '(("CN" . "x")) :public-key pk
                                        :signing-key sk)
      (ok (eq :sha384 (getf (rest (%last-call b)) :hash)) "P-384 key → SHA-384")
      (crypto-protocol:make-certificate :subject '(("CN" . "x")) :public-key pk
                                        :signing-key sk :hash :sha512)
      (ok (eq :sha512 (getf (rest (%last-call b)) :hash)) "explicit hash kept"))))

(deftest pq-without-backend-support
  (let ((crypto-protocol:*crypto-backend* (make-instance 'crypto-protocol:crypto-backend))
        (pk (%key 'crypto-protocol:public-key :ml-kem-768))
        (sk (%key 'crypto-protocol:private-key :ml-kem-768)))
    (ok (signals (crypto-protocol:generate-kem-key-pair :ml-kem-768)
                 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol:kem-encapsulate pk) 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol:kem-decapsulate sk (%octets* 1))
                 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol:generate-key-pair :ml-dsa-65)
                 'crypto-protocol:crypto-unsupported))
    (ok (signals (crypto-protocol:sign (%octets* 1) :key sk :algorithm :ml-dsa-65)
                 'crypto-protocol:crypto-unsupported)))
  (let ((crypto-protocol:*crypto-backend* nil))
    (ok (signals (crypto-protocol:generate-kem-key-pair :ml-kem-768)
                 'crypto-protocol:crypto-error))))

(deftest kem-facade
  (ok (equal '(:ml-kem-512 :ml-kem-768 :ml-kem-1024 :x25519-ml-kem-768)
             crypto-protocol:+kem-algorithms+))
  (ok (equal '(:ml-dsa-44 :ml-dsa-65 :ml-dsa-87) crypto-protocol:+ml-dsa-algorithms+))
  (ok (= 12 (length crypto-protocol:+slh-dsa-algorithms+)))
  (ok (member :slh-dsa-shake-256f crypto-protocol:+slh-dsa-algorithms+))
  (with-recording (b)
    (multiple-value-bind (sk pk) (crypto-protocol:generate-kem-key-pair :ml-kem-1024)
      (ok (equal '(:generate-kem-key-pair :ml-kem-1024) (%last-call b)))
      (multiple-value-bind (secret ciphertext) (crypto-protocol:kem-encapsulate pk)
        (ok (equalp (%octets* 7 7) secret) "→ (values shared-secret ciphertext)")
        (ok (equalp (%octets* 3 3 3) ciphertext))
        (ok (eq :ml-kem-1024 (second (%last-call b))) "algorithm from the key")
        (ok (equalp secret (crypto-protocol:kem-decapsulate sk ciphertext)))
        (ok (eq :ml-kem-1024 (second (%last-call b))))))
    (ok (signals (crypto-protocol:generate-kem-key-pair :ml-kem-2048)
                 'crypto-protocol:crypto-unsupported)
        "unknown KEM")
    (ok (signals (crypto-protocol:kem-encapsulate (%key 'crypto-protocol:public-key :rsa))
                 'crypto-protocol:crypto-unsupported)
        "not a KEM key")
    (ok (signals (crypto-protocol:kem-encapsulate (%octets* 1 2))
                 'crypto-protocol:crypto-key-error)
        "raw octets need :algorithm")
    (crypto-protocol:kem-encapsulate (%octets* 1 2) :algorithm :ml-kem-512)
    (ok (eq :ml-kem-512 (second (%last-call b))))))
