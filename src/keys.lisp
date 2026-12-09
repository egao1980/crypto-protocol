(in-package #:crypto-protocol)

;;; Key files on asn1-pkix: SubjectPublicKeyInfo, PKCS#8 (RFC 5958), encrypted
;;; PKCS#8 (PBES2, RFC 8018), PKCS#1 and SEC1 traditional keys. The backend
;;; does only the math (PBKDF2, CBC, public key derivation).

;;; ---------------------------------------------------------------------------
;;; Public keys
;;; ---------------------------------------------------------------------------

(defun %bit-octets (bit-string)
  (%expect (zerop (asn1:bit-string-unused-bits bit-string)) "key BIT STRING with unused bits")
  (asn1:bit-string-octets bit-string))

(defun %rsa-public-value (octets)
  (%decode 'asn1-pkix:rsa-public-key octets))

(defun %public-key-from-spki-value (spki der)
  (let* ((alg (getf spki :algorithm))
         (algorithm (%key-algorithm (getf alg :algorithm)))
         (key-octets (%bit-octets (getf spki :subject-public-key))))
    (multiple-value-bind (size curve)
        (case algorithm
          ((:rsa :rsa-pss)
           (values (integer-length (getf (%rsa-public-value key-octets) :modulus)) nil))
          (:ec
           (let ((curve (%curve-from-oid (%oid-of (getf alg :parameters)))))
             (values (and curve (%curve-bits curve)) curve)))
          (t (values nil nil)))
      (make-instance 'public-key :der der :algorithm algorithm :size size :curve curve))))

(defun %public-key-from-spki (der)
  (with-untrusted-input ()
    (let ((der (%octets der)))
      (%public-key-from-spki-value (%decode 'asn1-pkix:subject-public-key-info der) der))))

(defun %spki-der (algorithm-oid parameters key-octets)
  (%encode 'asn1-pkix:subject-public-key-info
           (list :algorithm (if parameters
                                (list :algorithm algorithm-oid :parameters parameters)
                                (list :algorithm algorithm-oid))
                 :subject-public-key (asn1:make-bit-string key-octets))))

(defun %spki-key-octets (key)
  "subjectPublicKey octets of PUBLIC-KEY (EC point, raw EdDSA key, PKCS#1 ...)."
  (with-untrusted-input ()
    (%bit-octets (getf (%decode 'asn1-pkix:subject-public-key-info (key-der key))
                       :subject-public-key))))

(defun make-public-key (algorithm &key n e curve point public)
  "PUBLIC-KEY from its parts. ALGORITHM :rsa (N, E), :ec (CURVE, POINT: the
uncompressed point octets), :ed25519 / :ed448 / :x25519 / :x448 / ML-DSA /
SLH-DSA / ML-KEM (PUBLIC: the raw public key octets)."
  (let ((der (ecase algorithm
               (:rsa (%spki-der (%key-algorithm-oid :rsa) (%null-node)
                                (%encode 'asn1-pkix:rsa-public-key
                                         (list :modulus n :public-exponent e))))
               (:ec (%spki-der (%key-algorithm-oid :ec) (asn1:make-node :oid (%curve-oid curve))
                               (%octets point)))
               ((:ed25519 :ed448 :x25519 :x448
                 :ml-dsa-44 :ml-dsa-65 :ml-dsa-87
                 :slh-dsa-sha2-128s :slh-dsa-sha2-128f :slh-dsa-sha2-192s :slh-dsa-sha2-192f
                 :slh-dsa-sha2-256s :slh-dsa-sha2-256f :slh-dsa-shake-128s :slh-dsa-shake-128f
                 :slh-dsa-shake-192s :slh-dsa-shake-192f :slh-dsa-shake-256s
                 :slh-dsa-shake-256f :ml-kem-512 :ml-kem-768 :ml-kem-1024)
                (%spki-der (%key-algorithm-oid algorithm) nil (%octets public))))))
    (%public-key-from-spki der)))

;;; ---------------------------------------------------------------------------
;;; Private keys (PKCS#8)
;;; ---------------------------------------------------------------------------

(defun %pkcs8-value (der)
  (let ((v (%decode 'asn1-pkix:one-asymmetric-key der)))
    (%expect (member (getf v :version) '(0 1)) "PKCS#8 version ~s" (getf v :version))
    v))

(defun %inner-octet-string (octets)
  "CurvePrivateKey ::= OCTET STRING (RFC 8410) inside the PKCS#8 privateKey."
  (%decode :octet-string octets))

(defun %private-key-from-pkcs8 (der)
  "PRIVATE-KEY for PKCS#8 DER (kept as KEY-DER). The public half is filled in
when the file has it; otherwise PRIVATE-KEY-PUBLIC-KEY asks the backend."
  (with-untrusted-input ()
    (let* ((der (%octets der))
           (v (%pkcs8-value der))
           (alg (getf v :private-key-algorithm))
           (algorithm (%key-algorithm (getf alg :algorithm)))
           (inner (getf v :private-key))
           (public-bits (getf v :public-key)))
      (case algorithm
        ((:rsa :rsa-pss)
         (let ((rsa (%decode 'asn1-pkix:rsa-private-key inner)))
           (make-instance 'private-key
                          :der der :algorithm algorithm
                          :size (integer-length (getf rsa :modulus))
                          :public-key (%public-key-from-spki
                                       (%spki-der (getf alg :algorithm) (getf alg :parameters)
                                                  (%encode 'asn1-pkix:rsa-public-key
                                                           (list :modulus (getf rsa :modulus)
                                                                 :public-exponent
                                                                 (getf rsa :public-exponent))))))))
        (:ec
         (let* ((ec (%decode 'asn1-pkix:ec-private-key inner))
                (params (or (getf alg :parameters)
                            (getf ec :parameters)))
                (curve (%curve-from-oid (%oid-of params)))
                (point (getf ec :public-key)))
           (%expect (eql 1 (getf ec :version)) "ECPrivateKey version ~s" (getf ec :version))
           (make-instance 'private-key
                          :der der :algorithm :ec :curve curve
                          :size (and curve (%curve-bits curve))
                          :public-key (and point curve
                                           (%public-key-from-spki
                                            (%spki-der (%key-algorithm-oid :ec)
                                                       (asn1:make-node :oid (%curve-oid curve))
                                                       (%bit-octets point)))))))
        (t
         (when (member algorithm '(:ed25519 :ed448 :x25519 :x448))
           (%inner-octet-string inner))     ; well-formed seed
         (make-instance 'private-key
                        :der der :algorithm algorithm
                        :public-key (and public-bits
                                         (%public-key-from-spki
                                          (%spki-der (getf alg :algorithm) nil
                                                     (%bit-octets public-bits))))))))))

(defun %pkcs8-der (algorithm-oid parameters inner &optional public)
  (%encode 'asn1-pkix:one-asymmetric-key
           (append (list :version 0
                         :private-key-algorithm (if parameters
                                                    (list :algorithm algorithm-oid
                                                          :parameters parameters)
                                                    (list :algorithm algorithm-oid))
                         :private-key inner)
                   (when public
                     (list :public-key (asn1:make-bit-string public))))))

(defun %mod-inverse (a m)
  (let ((r0 m) (r1 (mod a m)) (t0 0) (t1 1))
    (loop until (zerop r1)
          do (let ((q (floor r0 r1)))
               (psetf r0 r1 r1 (- r0 (* q r1))
                      t0 t1 t1 (- t0 (* q t1)))))
    (unless (= r0 1)
      (error 'crypto-key-error :message "RSA primes are not invertible"))
    (mod t0 m)))

(defun %ec-inner (d curve point &key with-parameters)
  (%encode 'asn1-pkix:ec-private-key
           (append (list :version 1 :private-key (%int-octets d (%curve-octets curve)))
                   (when with-parameters
                     (list :parameters (asn1:make-node :oid (%curve-oid curve))))
                   (when point
                     (list :public-key (asn1:make-bit-string (%octets point)))))))

(defun make-private-key (algorithm &key n e d p q curve point seed public)
  "PRIVATE-KEY from its parts (PKCS#8 DER is built). ALGORITHM :rsa (N E D P Q),
:ec (CURVE, D an integer, POINT the uncompressed public point when known),
:ed25519 / :ed448 / :x25519 / :x448 (SEED octets, PUBLIC octets when known)."
  (ecase algorithm
    (:rsa
     (let ((der (%pkcs8-der (%key-algorithm-oid :rsa) (%null-node)
                            (%encode 'asn1-pkix:rsa-private-key
                                     (list :version 0 :modulus n :public-exponent e
                                           :private-exponent d :prime1 p :prime2 q
                                           :exponent1 (mod d (1- p))
                                           :exponent2 (mod d (1- q))
                                           :coefficient (%mod-inverse q p))))))
       (%private-key-from-pkcs8 der)))
    (:ec
     (%private-key-from-pkcs8
      (%pkcs8-der (%key-algorithm-oid :ec) (asn1:make-node :oid (%curve-oid curve))
                  (%ec-inner d curve point))))
    ((:ed25519 :ed448 :x25519 :x448)
     (let ((key (%private-key-from-pkcs8
                 (%pkcs8-der (%key-algorithm-oid algorithm) nil
                             (asn1:encode-der (asn1:make-node :octet-string (%octets seed)))))))
       (when public
         (setf (slot-value key 'public-key) (make-public-key algorithm :public public)))
       key))))

(defun key-components (key)
  "Parts of KEY as a plist, for backends that keep keys in their own form.
Private :rsa (:n :e :d :p :q :dp :dq :qinv), :ec (:curve :d :point, :point
NIL when the file has none), EdDSA / X25519 / X448 (:seed, :public when
known). Public :rsa (:n :e), :ec (:curve :point), others (:public)."
  (with-untrusted-input ()
    (etypecase key
      (private-key
       (let* ((v (%pkcs8-value (key-der key)))
              (inner (getf v :private-key)))
         (case (key-algorithm key)
           ((:rsa :rsa-pss)
            (let ((r (%decode 'asn1-pkix:rsa-private-key inner)))
              (list :n (getf r :modulus) :e (getf r :public-exponent)
                    :d (getf r :private-exponent) :p (getf r :prime1) :q (getf r :prime2)
                    :dp (getf r :exponent1) :dq (getf r :exponent2)
                    :qinv (getf r :coefficient))))
           (:ec
            (let ((ec (%decode 'asn1-pkix:ec-private-key inner)))
              (list :curve (key-curve key)
                    :d (%octets-int (getf ec :private-key))
                    :point (let ((p (getf ec :public-key))) (and p (%bit-octets p))))))
           ((:ed25519 :ed448 :x25519 :x448)
            (list :seed (%inner-octet-string inner)
                  :public (let ((p (slot-value key 'public-key)))
                            (and p (%spki-key-octets p)))))
           (t (%unsupported-key "key components" key)))))
      (public-key
       (let ((octets (%spki-key-octets key)))
         (case (key-algorithm key)
           ((:rsa :rsa-pss)
            (let ((r (%rsa-public-value octets)))
              (list :n (getf r :modulus) :e (getf r :public-exponent))))
           (:ec (list :curve (key-curve key) :point octets))
           (t (list :public octets))))))))

;;; ---------------------------------------------------------------------------
;;; Traditional formats: PKCS#1 RSAPrivateKey, SEC1 ECPrivateKey
;;; ---------------------------------------------------------------------------

(defun %rsa-traditional-to-pkcs8 (der)
  (with-untrusted-input ()
    (%decode 'asn1-pkix:rsa-private-key der)
    (%private-key-from-pkcs8 (%pkcs8-der (%key-algorithm-oid :rsa) (%null-node) (%octets der)))))

(defun %ec-traditional-to-pkcs8 (der)
  (with-untrusted-input ()
    (let* ((ec (%decode 'asn1-pkix:ec-private-key der))
           (curve (%curve-from-oid (%oid-of (getf ec :parameters)))))
      (%expect curve "SEC1 key without a named curve")
      (%private-key-from-pkcs8
       (%pkcs8-der (%key-algorithm-oid :ec) (asn1:make-node :oid (%curve-oid curve))
                   (%ec-inner (%octets-int (getf ec :private-key)) curve
                              (let ((p (getf ec :public-key))) (and p (%bit-octets p)))))))))

(defun %traditional-der (key backend)
  "→ (values der label) of KEY as PKCS#1 / SEC1."
  (let ((c (key-components key)))
    (case (key-algorithm key)
      (:rsa (values (getf (%pkcs8-value (key-der key)) :private-key) "RSA PRIVATE KEY"))
      (:ec (values (%ec-inner (getf c :d) (key-curve key)
                              (or (getf c :point)
                                  (%spki-key-octets (private-key-public-key key backend)))
                              :with-parameters t)
                   "EC PRIVATE KEY"))
      (t (error 'crypto-unsupported
                :message (format nil "~s keys have no traditional format; use PKCS#8"
                                 (key-algorithm key)))))))

;;; ---------------------------------------------------------------------------
;;; Password-based encryption: PBES2 (RFC 8018) and PKCS#12 3DES (RFC 7292)
;;; ---------------------------------------------------------------------------

(asn1:define-asn1-type pkcs12-pbe-params
  (:sequence (salt :octet-string)
             (iterations :integer))
  "RFC 7292 appendix C pkcs-12PbeParams.")

(defparameter +cbc-ciphers+
  ;; name key-octets iv-octets
  '((:aes-128-cbc 16 16) (:aes-192-cbc 24 16) (:aes-256-cbc 32 16) (:des-ede3-cbc 24 8)))

(defparameter +hmac-hashes+
  '((:hmac-with-sha1 . :sha1) (:hmac-with-sha224 . :sha224) (:hmac-with-sha256 . :sha256)
    (:hmac-with-sha384 . :sha384) (:hmac-with-sha512 . :sha512)))

(defun %pbe-decrypt (backend algorithm-identifier data password)
  "Decrypt DATA (encrypted PKCS#8 or a PKCS#12 bag) under PASSWORD. A failed
decryption signals CRYPTO-BAD-PASSWORD."
  (let* ((oid (getf algorithm-identifier :algorithm))
         (params (getf algorithm-identifier :parameters))
         (name (asn1:oid-name oid)))
    (%expect params "encryption algorithm ~a without parameters" (or name oid))
    (flet ((decrypt (cipher key iv)
             (handler-case (backend-cbc-decrypt backend cipher key iv data)
               (crypto-authentication-error ()
                 (error 'crypto-bad-password :message "the key did not decrypt")))))
      (case name
        (:pbes2
         (let* ((p (asn1:node-to-value 'asn1-pkix:pbes2-params params))
                (kdf (getf p :key-derivation-func))
                (scheme (getf p :encryption-scheme))
                (cipher (assoc (asn1:oid-name (getf scheme :algorithm)) +cbc-ciphers+)))
           (unless (%oid= (getf kdf :algorithm) :pbkdf2)
             (error 'crypto-unsupported :message (format nil "PBES2 key derivation ~a"
                                                         (getf kdf :algorithm))))
           (unless cipher
             (error 'crypto-unsupported :message (format nil "PBES2 cipher ~a"
                                                         (getf scheme :algorithm))))
           (%expect (getf kdf :parameters) "PBKDF2 without parameters")
           (let* ((k (asn1:node-to-value 'asn1-pkix:pbkdf2-params (getf kdf :parameters)))
                  (salt-node (getf k :salt))
                  (prf (getf k :prf))
                  (hash (if prf
                            (or (cdr (assoc (asn1:oid-name (getf prf :algorithm)) +hmac-hashes+))
                                (error 'crypto-unsupported
                                       :message (format nil "PBKDF2 PRF ~a" (getf prf :algorithm))))
                            :sha1))
                  (iv-node (getf scheme :parameters)))
             (%expect (eq (asn1:node-type salt-node) :octet-string) "PBKDF2 salt is not an OCTET STRING")
             (%expect (and iv-node (eq (asn1:node-type iv-node) :octet-string)
                           (= (length (asn1:node-value iv-node)) (third cipher)))
                      "bad CBC IV")
             (%expect (or (null (getf k :key-length)) (eql (getf k :key-length) (second cipher)))
                      "PBKDF2 key length ~s for ~a" (getf k :key-length) (first cipher))
             (%check-iterations (getf k :iteration-count))
             (decrypt (first cipher)
                      (backend-pbkdf2 backend hash (%password-octets password)
                                      (asn1:node-value salt-node) (getf k :iteration-count)
                                      (second cipher))
                      (asn1:node-value iv-node)))))
        (:pbe-with-sha1-and-3-key-triple-des-cbc
         (let* ((p (asn1:node-to-value 'pkcs12-pbe-params params))
                (bmp (%bmp-password password))
                (iterations (%check-iterations (getf p :iterations))))
           (decrypt :des-ede3-cbc
                    (backend-pkcs12-kdf backend :sha1 bmp (getf p :salt) 1 iterations 24)
                    (backend-pkcs12-kdf backend :sha1 bmp (getf p :salt) 2 iterations 8))))
        (t (error 'crypto-unsupported
                  :message (format nil "password-based encryption ~a (legacy; load it with ~
crypto-backend-openssl and the legacy provider, or convert it)" (or name oid))))))))

(defvar *pbkdf2-iterations* 100000
  "PBKDF2 iterations for keys and bundles this library encrypts (PBKDF2-HMAC-SHA256).
OpenSSL writes 2048; OWASP (2023) asks 600000. Bind it for speed or strength.")

(defun %pbes2-encrypt (backend plaintext password &key (iterations *pbkdf2-iterations*))
  "→ (values algorithm-identifier ciphertext): PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC."
  (let* ((salt (backend-random-bytes backend 16))
         (iv (backend-random-bytes backend 16))
         (key (backend-pbkdf2 backend :sha256 (%password-octets password) salt iterations 32)))
    (values
     (list :algorithm (%oid :pbes2)
           :parameters
           (asn1:value-to-node
            'asn1-pkix:pbes2-params
            (list :key-derivation-func
                  (list :algorithm (%oid :pbkdf2)
                        :parameters (asn1:value-to-node
                                     'asn1-pkix:pbkdf2-params
                                     (list :salt (asn1:make-node :octet-string salt)
                                           :iteration-count iterations
                                           :prf (list :algorithm (%oid :hmac-with-sha256)
                                                      :parameters (%null-node)))))
                  :encryption-scheme (list :algorithm (%oid :aes-256-cbc)
                                           :parameters (asn1:make-node :octet-string iv)))))
     (backend-cbc-encrypt backend :aes-256-cbc key iv (%octets plaintext)))))

(defun %encrypted-pkcs8-der (backend der password)
  (multiple-value-bind (alg ct) (%pbes2-encrypt backend der password)
    (%encode 'asn1-pkix:encrypted-private-key-info
             (list :encryption-algorithm alg :encrypted-data ct))))

(defun %decrypt-pkcs8 (backend der password)
  "PRIVATE-KEY from EncryptedPrivateKeyInfo DER."
  (unless password
    (error 'crypto-password-required :message "the private key is encrypted"))
  (let* ((v (with-untrusted-input () (%decode 'asn1-pkix:encrypted-private-key-info der)))
         (plain (with-untrusted-input ()
                  (%pbe-decrypt backend (getf v :encryption-algorithm)
                                (getf v :encrypted-data) password))))
    (handler-case (%private-key-from-pkcs8 plain)
      (crypto-format-error ()
        (error 'crypto-bad-password :message "the private key did not decrypt")))))

;;; ---------------------------------------------------------------------------
;;; Default backend methods
;;; ---------------------------------------------------------------------------

(defun %der-shape (der)
  "→ :pkcs8 :encrypted :rsa or :ec for a private key DER, by its first fields."
  (with-untrusted-input ()
    (let* ((node (asn1:decode-der (%octets der)))
           (kids (asn1:node-children node)))
      (%expect (and (eq (asn1:node-type node) :sequence) (>= (length kids) 2))
               "not a private key")
      (let ((a (asn1:node-type (first kids))) (b (asn1:node-type (second kids))))
        (cond ((eq a :sequence) :encrypted)
              ((and (eq a :integer) (eq b :sequence)) :pkcs8)
              ((and (eq a :integer) (eq b :integer)) :rsa)
              ((and (eq a :integer) (eq b :octet-string)) :ec)
              (t (%format-error "not a private key")))))))

(defun %load-private-der (backend der shape password)
  (ecase shape
    (:pkcs8 (%private-key-from-pkcs8 der))
    (:encrypted (%decrypt-pkcs8 backend der password))
    (:rsa (%rsa-traditional-to-pkcs8 der))
    (:ec (%ec-traditional-to-pkcs8 der))))

(defparameter +private-key-labels+
  '(("PRIVATE KEY" . :pkcs8) ("ENCRYPTED PRIVATE KEY" . :encrypted)
    ("RSA PRIVATE KEY" . :rsa) ("EC PRIVATE KEY" . :ec)))

(defmethod backend-load-private-key ((b crypto-backend) octets format password)
  (let ((format (if (eq format :auto) (if (%pem-p octets) :pem :der) format)))
    (ecase format
      (:der (%load-private-der b octets (%der-shape octets) password))
      (:pem
       (let ((block (find-if (lambda (blk) (assoc (first blk) +private-key-labels+
                                                  :test #'string=))
                             (%pem-blocks octets))))
         (unless block
           (%format-error "no private key found"))
         (destructuring-bind (label headers der) block
           (when (search "ENCRYPTED" (or (cdr (assoc "Proc-Type" headers :test #'string-equal)) ""))
             (unless password
               (error 'crypto-password-required :message "the private key is encrypted"))
             (error 'crypto-unsupported
                    :message "legacy encrypted PEM (Proc-Type / DEK-Info); convert it to PKCS#8"))
           (%load-private-der b der (cdr (assoc label +private-key-labels+ :test #'string=))
                              password)))))))

(defun %public-key-from-pkcs1 (der)
  (with-untrusted-input ()
    (%rsa-public-value der)
    (%public-key-from-spki (%spki-der (%key-algorithm-oid :rsa) (%null-node) (%octets der)))))

(defmethod backend-load-public-key (b octets format)
  (declare (ignore b))
  (let ((format (if (eq format :auto) (if (%pem-p octets) :pem :der) format)))
    (ecase format
      (:der
       (if (with-untrusted-input ()
             (let ((kids (asn1:node-children (asn1:decode-der (%octets octets)))))
               (and kids (eq (asn1:node-type (first kids)) :integer))))
           (%public-key-from-pkcs1 octets)
           (%public-key-from-spki octets)))
      (:pem
       (let ((block (find-if (lambda (blk) (member (first blk) '("PUBLIC KEY" "RSA PUBLIC KEY")
                                                   :test #'string=))
                             (%pem-blocks octets))))
         (unless block (%format-error "no public key found"))
         (if (string= (first block) "PUBLIC KEY")
             (%public-key-from-spki (third block))
             (%public-key-from-pkcs1 (third block))))))))

(defun %check-der-key (key)
  (when (eq (key-encoding key) :raw)
    (error 'crypto-unsupported
           :message (format nil "~s keys have no standard key file format yet"
                            (key-algorithm key)))))

(defmethod backend-encode-private-key ((b crypto-backend) key encoding format password)
  (%check-der-key key)
  (multiple-value-bind (der label)
      (ecase format
        (:pkcs8 (if password
                    (values (%encrypted-pkcs8-der b (key-der key) password)
                            "ENCRYPTED PRIVATE KEY")
                    (values (key-der key) "PRIVATE KEY")))
        (:traditional (%traditional-der key b)))
    (ecase encoding
      (:der der)
      (:pem (%encode-pem label der)))))

(defmethod backend-encode-public-key ((b crypto-backend) key encoding)
  (%check-der-key key)
  (ecase encoding
    (:der (key-der key))
    (:pem (%encode-pem "PUBLIC KEY" (key-der key)))))
