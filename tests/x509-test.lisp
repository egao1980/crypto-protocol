(in-package #:crypto-protocol/tests)

;;; X.509 / key-file protocol tests with a stub backend. Parity with PyCA
;;; cryptography lives in egao1980/crypto-backend-openssl.

(defclass stub-backend (crypto-protocol:crypto-backend)
  ((calls :initform nil :accessor stub-calls)))

(defun %octets* (&rest xs)
  (make-array (length xs) :element-type '(unsigned-byte 8) :initial-contents xs))

(defmethod crypto-protocol:backend-load-private-key
    ((b stub-backend) data format password)
  (push (list :load-private-key data format password) (stub-calls b))
  (cond ((null password)
         (error 'crypto-protocol:crypto-password-required
                :message "key is encrypted"))
        ((string/= password "secret")
         (error 'crypto-protocol:crypto-bad-password :message "wrong"))
        (t (make-instance 'crypto-protocol:private-key
                          :der (%octets* 1 2 3) :algorithm :rsa :size 2048))))

(defmethod crypto-protocol:backend-digest ((b stub-backend) algorithm data
                                           &key (start 0) end)
  (declare (ignore start end))
  (push (list :digest algorithm data) (stub-calls b))
  (%octets* 9 9))

(defun %stub-cert (&rest initargs)
  (apply #'make-instance 'crypto-protocol:certificate
         :der (%octets* 48 1 2)
         :subject '(("CN" . "example.com"))
         :subject-string "CN=example.com"
         :not-before 100 :not-after 200
         initargs))

(deftest x509-without-backend
  (let ((crypto-protocol:*crypto-backend* nil))
    (ok (signals (crypto-protocol:load-certificate "x")
                 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:load-private-key "x")
                 'crypto-protocol:crypto-error))))

(deftest x509-in-the-protocol
  "Since 0.5.0 parsing is pure Lisp: a bare backend refuses bad input as a format error."
  (let ((crypto-protocol:*crypto-backend*
          (make-instance (quote crypto-protocol:crypto-backend))))
    (ok (signals (crypto-protocol:load-certificate (%octets* 48 0))
                 (quote crypto-protocol:crypto-format-error)))
    (ok (null (crypto-protocol:decode-pem "-----BEGIN X")))
    (ok (signals (crypto-protocol:load-pkcs12 (%octets* 48 0))
                 (quote crypto-protocol:crypto-format-error)))
    (ok (signals (crypto-protocol:sign (%octets* 1) :key (%octets* 1) :algorithm :ed25519)
                 (quote crypto-protocol:crypto-unsupported))
        "math stays in the backend")))

(deftest conditions-hierarchy
  (ok (subtypep 'crypto-protocol:crypto-format-error 'crypto-protocol:crypto-error))
  (ok (subtypep 'crypto-protocol:crypto-password-required 'crypto-protocol:crypto-key-error))
  (ok (subtypep 'crypto-protocol:crypto-bad-password 'crypto-protocol:crypto-key-error)))

(deftest certificate-readers
  (let ((c (%stub-cert :serial-number 42 :ca t :path-length 0
                       :key-usage '(:key-cert-sign)
                       :subject-alt-names '((:dns "a.example")))))
    (ok (= 42 (crypto-protocol:certificate-serial-number c)))
    (ok (equal '(("CN" . "example.com")) (crypto-protocol:certificate-subject c)))
    (ok (equal "CN=example.com" (crypto-protocol:certificate-subject-string c)))
    (ok (crypto-protocol:certificate-ca-p c))
    (ok (eql 0 (crypto-protocol:certificate-path-length c)))
    (ok (equal '(:key-cert-sign) (crypto-protocol:certificate-key-usage c)))
    (ok (equal '((:dns "a.example")) (crypto-protocol:certificate-subject-alt-names c)))
    (ok (equal '("a.example") (crypto-protocol:certificate-dns-names c)))
    (ok (crypto-protocol:certificate-valid-at-p c 150))
    (ok (not (crypto-protocol:certificate-valid-at-p c 201)))
    (ok (not (crypto-protocol:certificate-valid-at-p c 99)))
    (ok (search "CN=example.com" (princ-to-string c)))))

(deftest certificate-fingerprint-uses-digest
  (let* ((b (make-instance 'stub-backend))
         (crypto-protocol:*crypto-backend* b)
         (c (%stub-cert)))
    (ok (equalp (%octets* 9 9) (crypto-protocol:certificate-fingerprint c)))
    (ok (equal :sha256 (second (first (stub-calls b)))))
    (crypto-protocol:certificate-fingerprint c :algorithm :sha1)
    (ok (equal :sha1 (second (first (stub-calls b)))))))

(deftest load-private-key-use-password-restart
  (let ((crypto-protocol:*crypto-backend* (make-instance 'stub-backend)))
    (ok (signals (crypto-protocol:load-private-key "pem")
                 'crypto-protocol:crypto-password-required))
    (ok (signals (crypto-protocol:load-private-key "pem" :password "nope")
                 'crypto-protocol:crypto-bad-password))
    (let ((key (handler-bind ((crypto-protocol:crypto-password-required
                                (lambda (c)
                                  (crypto-protocol:use-password "secret" c))))
                 (crypto-protocol:load-private-key "pem"))))
      (ok (typep key 'crypto-protocol:private-key))
      (ok (eq :rsa (crypto-protocol:key-algorithm key)))
      (ok (= 2048 (crypto-protocol:key-size key))))))

(deftest load-private-key-passes-octets
  (let* ((b (make-instance 'stub-backend))
         (crypto-protocol:*crypto-backend* b))
    (crypto-protocol:load-private-key "AB" :password "secret")
    (destructuring-bind (op data format password) (first (stub-calls b))
      (ok (eq op :load-private-key))
      (ok (equalp data (%octets* 65 66)))
      (ok (typep data '(simple-array (unsigned-byte 8) (*))))
      (ok (eq format :auto))
      (ok (equal password "secret")))))
