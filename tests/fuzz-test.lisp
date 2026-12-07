(in-package #:crypto-protocol/tests)

;;; Certificates, CSRs, key files and PKCS#12 bundles are untrusted input.
;;; Mutate real files and feed every loader: the only conditions allowed out
;;; are CRYPTO-ERRORs, and no example may take long. The fake backend's
;;; all-zero HMAC and identity "cipher" let mutations reach the inner layers
;;; of encrypted keys and bundles.

(defvar *fuzz-iterations* 400 "Mutants per corpus file.")

(defvar *seed* 20261207)

(defun %rand (n)
  "Deterministic LCG in [0, N)."
  (setf *seed* (ldb (byte 48 0) (+ (* *seed* 25214903917) 11)))
  (mod (ash *seed* -16) n))

(defun %mutate (octets)
  (let ((v (copy-seq octets))
        (n (length octets)))
    (dotimes (k (1+ (%rand 3)) v)
      (when (zerop (length v)) (return v))
      (ecase (%rand 6)
        (0 (let ((i (%rand (length v)))) (setf (aref v i) (logxor (aref v i) (ash 1 (%rand 8))))))
        (1 (setf (aref v (%rand (length v))) (%rand 256)))
        (2 (setf v (subseq v 0 (%rand (length v)))))
        (3 (let ((i (%rand (length v))))
             (setf v (concatenate '(simple-array (unsigned-byte 8) (*))
                                  (subseq v 0 i) (vector (%rand 256)) (subseq v i)))))
        (4 (let ((i (%rand (length v))))
             (setf v (concatenate '(simple-array (unsigned-byte 8) (*))
                                  (subseq v 0 i) (subseq v (min (length v) (1+ i)))))))
        ;; a length octet near the start set to something large
        (5 (let ((i (%rand (min n 12 (length v)))))
             (setf (aref v i) (+ #x80 (%rand 5)))))))
    (coerce v '(simple-array (unsigned-byte 8) (*)))))

(defun %pem-der (file)
  (cdr (first (crypto-protocol:decode-pem (fixture file)))))

(defun %corpus ()
  (with-fake
    (multiple-value-bind (ca leaf ca-key leaf-key) (%ca-and-leaf)
      (declare (ignore ca-key))
      (list
       (cons :certificate (read-octets (fixture "pyca/rsa-cert.der")))
       (cons :certificate (%pem-der "pyca/ca-cert.pem"))
       (cons :certificate (%pem-der "pyca/ed25519-cert.pem"))
       (cons :certificate (crypto-protocol:certificate-der leaf))
       (cons :csr (read-octets (fixture "csr.der")))
       (cons :private-key (read-octets (fixture "pyca/rsa-key.der")))
       (cons :private-key (%pem-der "pyca/rsa-key-traditional.pem"))
       (cons :private-key (crypto-protocol:key-der leaf-key))
       (cons :private-key (crypto-protocol:encode-private-key leaf-key :encoding :der
                                                                       :format :traditional))
       (cons :private-key (crypto-protocol:encode-private-key leaf-key :encoding :der
                                                                       :password "pw"))
       (cons :private-key (read-octets (fixture "pyca/rsa-key-enc.der")))
       (cons :public-key (%pem-der "pyca/rsa-pub.pem"))
       (cons :pkcs12 (read-octets (fixture "pyca/leaf.p12")))
       (cons :pkcs12 (crypto-protocol:encode-pkcs12 :private-key leaf-key :certificate leaf
                                                    :ca-certificates (list ca) :password "pw"))
       (cons :pkcs12 (crypto-protocol:encode-pkcs12 :private-key leaf-key :certificate leaf
                                                    :ca-certificates (list ca)))))))

(defun %feed (kind octets ca)
  (ecase kind
    (:certificate
     (let ((c (crypto-protocol:load-certificate octets)))
       (crypto-protocol:verify-certificate-signature c ca)))
    (:csr (crypto-protocol:verify-csr-signature (crypto-protocol:load-csr octets)))
    (:private-key
     (let ((k (crypto-protocol:load-private-key octets :password "pw")))
       (crypto-protocol:key-components k)
       (crypto-protocol:private-key-public-key k)))
    (:public-key (crypto-protocol:key-components (crypto-protocol:load-public-key octets)))
    (:pkcs12 (crypto-protocol:load-pkcs12 octets :password "pw"))))

(deftest fuzz-loaders-signal-only-crypto-errors
  (let ((corpus (%corpus))
        (ca (with-fake (%ca-and-leaf)))
        (examples 0) (crypto-errors 0) (others '()) (slow '())
        (*seed* 20261207))
    (with-fake
      (let ((crypto-protocol:*max-kdf-iterations* 100000))
        (loop for (kind . octets) in corpus
              do (dotimes (i *fuzz-iterations*)
                   (let ((m (%mutate octets))
                         (start (get-internal-real-time)))
                     (incf examples)
                     (handler-case (%feed kind m ca)
                       (crypto-protocol:crypto-error () (incf crypto-errors))
                       (error (e) (push (list kind (type-of e) (princ-to-string e)) others)))
                     (when (> (- (get-internal-real-time) start)
                              (* 2 internal-time-units-per-second))
                       (push (list kind (length m)) slow)))))))
    (format t "~&  fuzz: ~d examples, ~d crypto-error, ~d other, ~d slow~%"
            examples crypto-errors (length others) (length slow))
    (ok (null others) (format nil "non-crypto conditions: ~s" (subseq others 0 (min 5 (length others)))))
    (ok (null slow) "no example over 2 s")
    (ok (> crypto-errors (floor examples 3)) "most mutants are refused")))
