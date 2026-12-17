(in-package #:crypto-protocol)

;;; ASN.1 glue on asn1-protocol: untrusted-input errors, names, times,
;;; algorithm identifiers, ECDSA signature forms.

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defvar *max-kdf-iterations* 1000000
  "Most PBKDF2 / PKCS#12 KDF iterations an encrypted key or bundle may ask for.
More signals CRYPTO-FORMAT-ERROR with a CONTINUE restart. NIL: no limit.")

;;; ---------------------------------------------------------------------------
;;; Errors
;;; ---------------------------------------------------------------------------

(defun %format-error (control &rest args)
  (error 'crypto-format-error :message (apply #'format nil control args)))

(defun %wrap-format-error (c)
  (error 'crypto-format-error :cause c :message (princ-to-string c)))

(defmacro with-untrusted-input (() &body body)
  "Run BODY; an ASN1-ERROR or ENCODING-ERROR in it becomes CRYPTO-FORMAT-ERROR
with :cause, signalled while the original restarts are still active."
  `(handler-bind ((asn1:asn1-error #'%wrap-format-error)
                  (stack-encoding:encoding-error #'%wrap-format-error))
     ,@body))

(defun %build-error (c)
  (error 'crypto-error :cause c :message (princ-to-string c)))

(defmacro with-asn1-building (() &body body)
  "Run BODY; an ASN1-ERROR while encoding caller data becomes CRYPTO-ERROR."
  `(handler-bind ((asn1:asn1-error #'%build-error))
     ,@body))

(defun %expect (ok control &rest args)
  (unless ok (apply #'%format-error control args)))

(defun %check-iterations (n)
  (%expect (and (integerp n) (plusp n)) "bad iteration count ~s" n)
  (when (and *max-kdf-iterations* (> n *max-kdf-iterations*))
    (restart-case (%format-error "~d KDF iterations, above *max-kdf-iterations* (~d)"
                                 n *max-kdf-iterations*)
      (continue ()
        :report "Run the key derivation anyway."
        nil)))
  n)

;;; ---------------------------------------------------------------------------
;;; Octets
;;; ---------------------------------------------------------------------------

(defun %bytes (&rest parts)
  (apply #'concatenate 'octets parts))

(defun %int-octets (n size)
  "Unsigned big-endian N in SIZE octets."
  (let ((out (make-array size :element-type '(unsigned-byte 8))))
    (dotimes (i size out)
      (setf (aref out (- size 1 i)) (ldb (byte 8 (* 8 i)) n)))))

(defun %octets-int (octets)
  (reduce (lambda (acc b) (+ (ash acc 8) b)) octets :initial-value 0))

(defun %utf-8 (string)
  (coerce (stack-encoding:encode string :encoding :utf-8) 'octets))

(defun %password-octets (password)
  (etypecase password
    (null (make-array 0 :element-type '(unsigned-byte 8)))
    (string (%utf-8 password))
    (vector (%octets password))))

(defun %bmp-password (password)
  "PKCS#12 password: BMPString (UTF-16BE) plus two zero octets."
  (let ((s (etypecase password
             (string password)
             (vector (stack-encoding:decode (%octets password) :encoding :utf-8)))))
    (coerce (concatenate 'vector
                         (stack-encoding:encode s :encoding :utf-16be)
                         #(0 0))
            'octets)))

(defun %constant-time-equal (a b)
  (and (= (length a) (length b))
       (zerop (loop for x across a for y across b
                    sum (logxor x y)))))

(defun %hex (octets)
  (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))

;;; ---------------------------------------------------------------------------
;;; Decode / encode wrappers
;;; ---------------------------------------------------------------------------

(defun %decode (type octets &key (mode :der))
  (asn1:decode-asn1 type (%octets octets) :mode mode))

(defun %encode (type value)
  (with-asn1-building () (asn1:encode-asn1 type value)))

(defun %null-node () (asn1:make-node :null nil))

(defun %oid-of (node)
  "Dotted OID in NODE (an :any field), or NIL."
  (and (asn1:nodep node) (eq (asn1:node-type node) :oid) (asn1:node-value node)))

(defun %oid (name)
  (asn1:oid-from-name name))

(defun %oid= (oid name)
  (equal oid (asn1:oid-from-name name)))

;;; ---------------------------------------------------------------------------
;;; Names (RFC 5280 4.1.2.4, strings RFC 4514)
;;; ---------------------------------------------------------------------------

(defparameter +name-attributes+
  '(("2.5.4.3" . "CN") ("2.5.4.6" . "C") ("2.5.4.7" . "L") ("2.5.4.8" . "ST")
    ("2.5.4.9" . "street") ("2.5.4.10" . "O") ("2.5.4.11" . "OU")
    ("2.5.4.5" . "serialNumber") ("2.5.4.4" . "SN") ("2.5.4.42" . "GN")
    ("2.5.4.12" . "title") ("2.5.4.17" . "postalCode") ("2.5.4.43" . "initials")
    ("2.5.4.44" . "generationQualifier") ("2.5.4.46" . "dnQualifier")
    ("2.5.4.65" . "pseudonym") ("2.5.4.15" . "businessCategory")
    ("2.5.4.97" . "organizationIdentifier")
    ("0.9.2342.19200300.100.1.25" . "DC") ("0.9.2342.19200300.100.1.1" . "UID")
    ("1.2.840.113549.1.9.1" . "emailAddress")
    ("1.3.6.1.4.1.311.60.2.1.3" . "jurisdictionC")
    ("1.3.6.1.4.1.311.60.2.1.2" . "jurisdictionST")
    ("1.3.6.1.4.1.311.60.2.1.1" . "jurisdictionL"))
  "Attribute OIDs and the short names OpenSSL (and PyCA) print for them.")

(defparameter +string-types+
  '(:utf8-string :printable-string :ia5-string :t61-string :bmp-string
    :universal-string :visible-string :numeric-string))

(defun %attribute-name (oid)
  (or (cdr (assoc oid +name-attributes+ :test #'string=)) oid))

(defun %attribute-oid (field)
  (let ((name (if (symbolp field) (symbol-name field) field)))
    (cond ((asn1:oid-string-p name) name)
          ((car (rassoc name +name-attributes+ :test #'string-equal)))
          (t (error 'crypto-error
                    :message (format nil "unknown name attribute ~s" field))))))

(defun %attribute-value-string (node)
  "→ (values text hex-p). A string type gives its text; any other type gives
#<hex of its DER> and HEX-P true (RFC 4514 2.4)."
  (if (member (asn1:node-type node) +string-types+)
      (values (asn1:node-value node) nil)
      (values (concatenate 'string "#" (%hex (asn1:node-der node))) t)))

(defun %rdns (name)
  "RDN list of a decoded NAME choice: list of lists of (oid . node)."
  (destructuring-bind (kind rdns) name
    (%expect (eq kind :rdn-sequence) "unknown Name form ~s" kind)
    (loop for rdn in rdns
          collect (loop for atv in rdn
                        collect (cons (getf atv :type) (getf atv :value))))))

(defun %name-alist (name)
  "Alist ((\"C\" . \"US\") (\"CN\" . \"x\")) in DER order."
  (loop for rdn in (%rdns name)
        append (loop for (oid . node) in rdn
                     collect (cons (%attribute-name oid) (%attribute-value-string node)))))

(defun %escape-rfc4514 (value)
  "RFC 4514 2.4 escaping of a string VALUE (a leading # included: only a value
of a non-string type prints as #hex, and that one is not passed here)."
  (with-output-to-string (s)
    (loop with n = (length value)
          for i from 0
          for c across value
          do (cond ((find c ",+\"\\<>;") (write-char #\\ s) (write-char c s))
                   ((or (and (= i 0) (find c "# "))
                        (and (= i (1- n)) (char= c #\Space)))
                    (write-char #\\ s) (write-char c s))
                   ((or (< (char-code c) 32) (= (char-code c) 127))
                    (format s "\\~2,'0X" (char-code c)))
                   (t (write-char c s))))))

(defun %name-string (name)
  "RFC 4514 string, most specific RDN first."
  (format nil "~{~a~^,~}"
          (reverse
           (loop for rdn in (%rdns name)
                 collect (format nil "~{~a~^+~}"
                                 (loop for (oid . node) in rdn
                                       collect (format nil "~a=~a" (%attribute-name oid)
                                                       (multiple-value-bind (text hex-p) (%attribute-value-string node)
                                                         (if hex-p text (%escape-rfc4514 text))))))))))

(defun %printable-p (string)
  (every (lambda (c) (or (alphanumericp c) (find c " '()+,-./:=?"))) string))

(defun %name-value (alist)
  "Decoded-NAME value for an alist (one attribute per RDN)."
  (list :rdn-sequence
        (loop for (field . value) in alist
              for oid = (%attribute-oid field)
              collect (list
                       (list :type oid
                             :value (with-asn1-building ()
                                      (asn1:make-node
                                       (cond ((and (member oid '("2.5.4.6" "2.5.4.5" "2.5.4.46")
                                                           :test #'string=)
                                                   (%printable-p value)
                                                   (every (lambda (c) (< (char-code c) 128)) value))
                                              :printable-string)
                                             ((member oid '("1.2.840.113549.1.9.1"
                                                            "0.9.2342.19200300.100.1.25")
                                                      :test #'string=)
                                              :ia5-string)
                                             (t :utf8-string))
                                       value)))))))

;;; ---------------------------------------------------------------------------
;;; Times
;;; ---------------------------------------------------------------------------

(defun %time-value (time)
  (floor (second time)))

(defun %x509-time (universal-time)
  (let ((year (nth-value 5 (decode-universal-time universal-time 0))))
    (list (if (< 1949 year 2050) :utc-time :generalized-time) universal-time)))

;;; ---------------------------------------------------------------------------
;;; Key algorithms and curves
;;; ---------------------------------------------------------------------------

(defparameter +key-algorithm-oids+
  '((:rsa . "1.2.840.113549.1.1.1") (:rsa-pss . "1.2.840.113549.1.1.10")
    (:ec . "1.2.840.10045.2.1") (:dsa . "1.2.840.10040.4.1")
    (:ed25519 . "1.3.101.112") (:ed448 . "1.3.101.113")
    (:x25519 . "1.3.101.110") (:x448 . "1.3.101.111"))
  "Key types whose name differs from the OID registry name or has no parameters.")

(defun %key-algorithm (oid)
  "crypto-protocol key algorithm keyword for a SubjectPublicKeyInfo OID."
  (or (car (rassoc oid +key-algorithm-oids+ :test #'string=))
      (let ((name (asn1:oid-name oid)))
        (if (and name (or (pq-signature-algorithm-p name) (kem-algorithm-p name)))
            name
            (or name oid)))))

(defun %key-algorithm-oid (algorithm)
  (or (cdr (assoc algorithm +key-algorithm-oids+))
      (and (or (pq-signature-algorithm-p algorithm) (kem-algorithm-p algorithm))
           (asn1:oid-from-name algorithm))
      (error 'crypto-unsupported
             :message (format nil "no key file format for ~s keys" algorithm))))

(defparameter +curves+
  ;; keyword oid bits octets
  '((:p-256 "1.2.840.10045.3.1.7" 256 32)
    (:p-384 "1.3.132.0.34" 384 48)
    (:p-521 "1.3.132.0.35" 521 66)
    (:secp256k1 "1.3.132.0.10" 256 32)
    (:brainpool-p256r1 "1.3.36.3.3.2.8.1.1.7" 256 32)
    (:brainpool-p384r1 "1.3.36.3.3.2.8.1.1.11" 384 48)
    (:brainpool-p512r1 "1.3.36.3.3.2.8.1.1.13" 512 64)))

(defun %curve-from-oid (oid)
  (first (find oid +curves+ :key #'second :test #'equal)))

(defun %curve-oid (curve)
  (or (second (assoc curve +curves+))
      (error 'crypto-unsupported :message (format nil "unknown curve ~s" curve))))

(defun %curve-bits (curve) (third (assoc curve +curves+)))

(defun %curve-octets (curve)
  (or (fourth (assoc curve +curves+))
      (error 'crypto-unsupported :message (format nil "unknown curve ~s" curve))))

;;; ---------------------------------------------------------------------------
;;; Signature algorithms
;;; ---------------------------------------------------------------------------

(asn1:define-asn1-type rsassa-pss-params
  (:sequence (hash-algorithm (:explicit 0 asn1-pkix:algorithm-identifier) :optional t)
             (mask-gen-algorithm (:explicit 1 asn1-pkix:algorithm-identifier) :optional t)
             (salt-length (:explicit 2 :integer) :optional t)
             (trailer-field (:explicit 3 :integer) :optional t))
  "RFC 4055 RSASSA-PSS-params.")

(defparameter +signature-oids+
  ;; oid-name family hash
  '((:sha1-with-rsa-encryption :rsa-pkcs1 :sha1)
    (:sha224-with-rsa-encryption :rsa-pkcs1 :sha224)
    (:sha256-with-rsa-encryption :rsa-pkcs1 :sha256)
    (:sha384-with-rsa-encryption :rsa-pkcs1 :sha384)
    (:sha512-with-rsa-encryption :rsa-pkcs1 :sha512)
    (:ecdsa-with-sha1 :ecdsa :sha1)
    (:ecdsa-with-sha224 :ecdsa :sha224)
    (:ecdsa-with-sha256 :ecdsa :sha256)
    (:ecdsa-with-sha384 :ecdsa :sha384)
    (:ecdsa-with-sha512 :ecdsa :sha512)))

(defparameter +ecdsa-algorithms+
  ;; ((curve hash) . sign keyword). Certificates may pair any curve with any
  ;; SHA hash (a P-384 CA signing with SHA-256 is common), so all pairs.
  (loop for (curve tag) in '((:p-256 "P256") (:p-384 "P384") (:p-521 "P521"))
        nconc (loop for hash in '(:sha1 :sha224 :sha256 :sha384 :sha512)
                    collect (cons (list curve hash)
                                  (intern (format nil "ECDSA-~a-~a" tag hash) :keyword)))))

(defun %pss-hash (params)
  "Hash of RSASSA-PSS PARAMS (a node) when it is a form SIGN can do: MGF1 with
the same hash and a salt as long as the hash. Else NIL."
  (let* ((p (asn1:node-to-value 'rsassa-pss-params params))
         (hash (let ((h (getf p :hash-algorithm)))
                 (if h (asn1:oid-name (getf h :algorithm)) :sha1)))
         (mgf (getf p :mask-gen-algorithm))
         (mgf-hash (if mgf
                       (and (%oid= (getf mgf :algorithm) :mgf1)
                            (let ((inner (getf mgf :parameters)))
                              (and inner
                                   (asn1:oid-name
                                    (getf (asn1:node-to-value 'asn1-pkix:algorithm-identifier
                                                              inner)
                                          :algorithm)))))
                       :sha1))
         (salt (getf p :salt-length 20)))
    (and (eq hash mgf-hash)
         (member hash '(:sha256 :sha384 :sha512))
         (= salt (%hash-sizes hash))
         (eql 1 (getf p :trailer-field 1))
         hash)))

(defun %signature-scheme (algorithm-identifier key)
  "SIGN / VERIFY algorithm keyword for a signature ALGORITHM-IDENTIFIER (decoded)
and the signer's KEY."
  (let* ((oid (getf algorithm-identifier :algorithm))
         (name (asn1:oid-name oid))
         (entry (assoc name +signature-oids+)))
    (flet ((unsupported ()
             (error (quote crypto-unsupported)
                    :message (format nil "signature algorithm ~a with ~s~@[ ~s~] keys"
                                     (or name oid) (key-algorithm key) (key-curve key))))
           (wrong-key ()
             (error (quote crypto-authentication-error)
                    :message (format nil "a ~s key cannot have made a ~a signature"
                                     (key-algorithm key) (or name oid)))))
      (cond ((and entry (eq (second entry) :rsa-pkcs1))
             (unless (member (key-algorithm key) (quote (:rsa :rsa-pss))) (wrong-key))
             (intern (format nil "RSA-PKCS1-~a" (third entry)) :keyword))
            ((and entry (eq (second entry) :ecdsa))
             (unless (eq (key-algorithm key) :ec) (wrong-key))
             (or (cdr (assoc (list (key-curve key) (third entry)) +ecdsa-algorithms+
                             :test #'equal))
                 (unsupported)))
            ((eq name :rsassa-pss)
             (let ((hash (and (getf algorithm-identifier :parameters)
                              (%pss-hash (getf algorithm-identifier :parameters)))))
               (unless hash (unsupported))
               (unless (member (key-algorithm key) (quote (:rsa :rsa-pss))) (wrong-key))
               (intern (format nil "RSA-PSS-~a" hash) :keyword)))
            ((member name '(:ed25519 :ed448))
             (unless (eq (key-algorithm key) name) (wrong-key))
             name)
            ((and name (pq-signature-algorithm-p name))
             (unless (eq (key-algorithm key) name) (wrong-key))
             name)
            (t (unsupported))))))

(defun %signing-algorithm-identifier (key hash)
  "→ (values algorithm-identifier sign-algorithm) for signing with KEY."
  (let ((algorithm (key-algorithm key)))
    (cond ((eq algorithm :rsa)
           (let ((name (or (car (find-if (lambda (e) (and (eq (second e) :rsa-pkcs1)
                                                          (eq (third e) hash)))
                                         +signature-oids+))
                           (error 'crypto-unsupported
                                  :message (format nil "RSA signature hash ~s" hash)))))
             (values (list :algorithm (%oid name) :parameters (%null-node))
                     (intern (format nil "RSA-PKCS1-~a" hash) :keyword))))
          ((eq algorithm :ec)
           (let ((sign (or (cdr (assoc (list (key-curve key) hash) +ecdsa-algorithms+
                                       :test #'equal))
                           (error 'crypto-unsupported
                                  :message (format nil "ECDSA ~s with ~s" (key-curve key) hash)))))
             (values (list :algorithm (%oid (intern (format nil "ECDSA-WITH-~a" hash) :keyword)))
                     sign)))
          ((or (member algorithm '(:ed25519 :ed448)) (pq-signature-algorithm-p algorithm))
           (values (list :algorithm (%oid algorithm)) algorithm))
          (t (%unsupported-key "certificate signature" key)))))

;;; ---------------------------------------------------------------------------
;;; ECDSA signatures: DER SEQUENCE { r, s } <-> raw r || s (IEEE P1363)
;;; ---------------------------------------------------------------------------

(defun ecdsa-raw-to-der (raw)
  "DER Ecdsa-Sig-Value for a raw r || s signature (two equal halves)."
  (let* ((raw (%octets raw))
         (half (floor (length raw) 2)))
    (unless (and (plusp half) (evenp (length raw)))
      (error 'crypto-format-error :message "raw ECDSA signature of odd length"))
    (asn1:encode-der
     (asn1:make-node :sequence
                     (list (asn1:make-node :integer (%octets-int (subseq raw 0 half)))
                           (asn1:make-node :integer (%octets-int (subseq raw half))))))))

(defun ecdsa-der-to-raw (der size)
  "Raw r || s, each SIZE octets (32 for P-256, 48 for P-384, 66 for P-521), for a
DER Ecdsa-Sig-Value. Malformed input signals CRYPTO-FORMAT-ERROR."
  (with-untrusted-input ()
    (let ((node (asn1:decode-der (%octets der))))
      (%expect (and (eq (asn1:node-type node) :sequence)
                    (= 2 (length (asn1:node-children node)))
                    (every (lambda (n) (eq (asn1:node-type n) :integer))
                           (asn1:node-children node)))
               "not an ECDSA signature")
      (destructuring-bind (r s) (mapcar #'asn1:node-value (asn1:node-children node))
        (%expect (and (<= 0 r) (<= 0 s) (< r (ash 1 (* 8 size))) (< s (ash 1 (* 8 size))))
                 "ECDSA signature values out of range")
        (%bytes (%int-octets r size) (%int-octets s size))))))
