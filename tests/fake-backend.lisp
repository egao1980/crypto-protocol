(in-package #:crypto-protocol/tests)

;;; A backend with fake, deterministic math. It is not cryptography: it lets
;;; the protocol's own parsing, building and PKCS#12 code run end to end
;;; without a real backend (those live in crypto-backend-ironclad / -openssl).
;;;   digest      FNV-style mix of the input, the hash's output size
;;;   hmac        all zeros (so a fuzzed bundle's MAC still "verifies")
;;;   pbkdf2      key = salt repeated
;;;   cbc         identity plus PKCS#7 padding (padding is checked)
;;;   sign        the digest of the message; ECDSA: raw r || s of the curve size

(defclass fake-backend (crypto-protocol:crypto-backend) ())

(defun fixture (name)
  (asdf:system-relative-pathname "crypto-protocol"
                                 (concatenate 'string "tests/fixtures/" name)))

(defun read-octets (path)
  (with-open-file (in path :element-type '(unsigned-byte 8))
    (let ((out (make-array (file-length in) :element-type '(unsigned-byte 8))))
      (read-sequence out in)
      out)))

(defun hex (octets)
  (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))

(defun %size (hash)
  (ecase hash (:sha1 20) (:sha224 28) (:sha256 32) (:sha384 48) (:sha512 64)))

(defun fake-hash (data n)
  (let ((h #xcbf29ce484222325)
        (out (make-array n :element-type '(unsigned-byte 8))))
    (loop for b across data
          do (setf h (ldb (byte 64 0) (* (logxor h b) #x100000001b3))))
    (dotimes (i n out)
      (setf h (ldb (byte 64 0) (* (logxor h i) #x100000001b3))
            (aref out i) (ldb (byte 8 24) h)))))

(defmethod crypto-protocol:backend-digest ((b fake-backend) algorithm data &key (start 0) end)
  (fake-hash (subseq data start end) (%size algorithm)))

(defmethod crypto-protocol:backend-hmac ((b fake-backend) algorithm key data &key start end)
  (declare (ignore key data start end))
  (make-array (%size algorithm) :element-type '(unsigned-byte 8) :initial-element 0))

(defmethod crypto-protocol:backend-random-bytes ((b fake-backend) n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element 7))

(defmethod crypto-protocol:backend-pbkdf2 ((b fake-backend) hash password salt iterations length)
  (declare (ignore hash password iterations))
  (let ((out (make-array length :element-type '(unsigned-byte 8))))
    (dotimes (i length out) (setf (aref out i) (aref salt (mod i (length salt)))))))

(defmethod crypto-protocol:backend-cbc-encrypt ((b fake-backend) cipher key iv plaintext)
  (declare (ignore cipher key iv))
  (let ((pad (- 16 (mod (length plaintext) 16))))
    (concatenate '(simple-array (unsigned-byte 8) (*)) plaintext
                 (make-array pad :element-type '(unsigned-byte 8) :initial-element pad))))

(defmethod crypto-protocol:backend-cbc-decrypt ((b fake-backend) cipher key iv ciphertext)
  (declare (ignore cipher key iv))
  (let* ((n (length ciphertext))
         (pad (if (plusp n) (aref ciphertext (1- n)) 0)))
    (unless (and (<= 1 pad 16) (<= pad n)
                 (every (lambda (x) (= x pad)) (subseq ciphertext (- n pad))))
      (error 'crypto-protocol:crypto-authentication-error :message "bad padding"))
    (subseq ciphertext 0 (- n pad))))

(defun fake-signature (algorithm message)
  (let ((n (let ((name (string algorithm)))
             (cond ((search "ECDSA-P256" name) 64) ((search "ECDSA-P384" name) 96)
                   ((search "ECDSA-P521" name) 132) (t 48)))))
    (let ((s (fake-hash message n)))
      ;; ECDSA r, s with a zero top octet now and then, to test DER minimal ints
      (when (> n 64) (setf (aref s 0) 0))
      s)))

(defmethod crypto-protocol:backend-sign ((b fake-backend) algorithm key message &key)
  (declare (ignore key))
  (fake-signature algorithm message))

(defmethod crypto-protocol:backend-verify ((b fake-backend) algorithm key message signature &key)
  (declare (ignore key))
  (if (equalp signature (fake-signature algorithm message))
      t
      (error 'crypto-protocol:crypto-authentication-error :message "fake signature")))

(defmethod crypto-protocol:backend-derive-public-key ((b fake-backend) key)
  (crypto-protocol:make-public-key (crypto-protocol:key-algorithm key)
                                   :public (fake-hash (crypto-protocol:key-der key) 32)))

(defmacro with-fake (&body body)
  `(let ((crypto-protocol:*crypto-backend* (make-instance 'fake-backend))
         (crypto-protocol:*pbkdf2-iterations* 1000))
     ,@body))

(defvar *gold*
  (with-open-file (in (fixture "pyca/gold.sexp"))
    (with-standard-io-syntax
      (let ((*read-eval* nil)) (read in)))))

(defun gold (kind file)
  (find file (getf *gold* kind) :key (lambda (p) (getf p :file)) :test #'string=))
