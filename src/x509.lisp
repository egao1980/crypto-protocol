(in-package #:crypto-protocol)

;;; X.509 certificates and key files: PEM, DER, PKCS#8, PKCS#12.
;;; Shape: PyCA cryptography x509 / serialization · Java CertificateFactory /
;;; KeyStore · Node crypto.X509Certificate / KeyObject.
;;;
;;; Certificates and keys are plain Lisp data: the DER bytes plus the parsed
;;; fields. Backends (crypto-backend-openssl) parse, build and encode them.

;;; ---------------------------------------------------------------------------
;;; Data
;;; ---------------------------------------------------------------------------

(defclass crypto-key ()
  ((der :initarg :der :reader key-der
        :documentation "Private: PKCS#8 PrivateKeyInfo DER. Public: SubjectPublicKeyInfo DER.")
   (algorithm :initarg :algorithm :reader key-algorithm
              :documentation ":rsa :ec :ed25519 :ed448 :x25519 :x448 :dsa :rsa-pss,
post-quantum :ml-kem-512/768/1024 :x25519-ml-kem-768 :ml-dsa-44/65/87 :slh-dsa-*")
   (encoding :initarg :encoding :initform :der :reader key-encoding
             :documentation ":der (PKCS#8 / SubjectPublicKeyInfo), or :raw for algorithms
with no standard DER yet (the hybrid :x25519-ml-kem-768: the raw key encoding).")
   (size :initarg :size :initform nil :reader key-size
         :documentation "Key size in bits.")
   (curve :initarg :curve :initform nil :reader key-curve
          :documentation "EC curve, e.g. :p-256; NIL for other key types."))
  (:documentation "Key material read from or written to key files."))

(defclass private-key (crypto-key)
  ((public-key :initarg :public-key :initform nil :reader private-key-public-key))
  (:documentation "Private key. KEY-DER is the unencrypted PKCS#8 DER."))

(defclass public-key (crypto-key) ()
  (:documentation "Public key. KEY-DER is the SubjectPublicKeyInfo DER."))

(defmethod print-object ((k crypto-key) stream)
  (print-unreadable-object (k stream :type t)
    (format stream "~s~@[ ~d~]~@[ ~s~]" (key-algorithm k) (key-size k) (key-curve k))))

(defclass certificate ()
  ((der :initarg :der :reader certificate-der)
   (version :initarg :version :initform 3 :reader certificate-version)
   (serial-number :initarg :serial-number :initform nil
                  :reader certificate-serial-number)
   (subject :initarg :subject :initform nil :reader certificate-subject
            :documentation "Alist ((\"C\" . \"US\") (\"CN\" . \"example.com\")) in DER order.")
   (subject-string :initarg :subject-string :initform nil
                   :reader certificate-subject-string
                   :documentation "RFC 4514 string, most specific first.")
   (issuer :initarg :issuer :initform nil :reader certificate-issuer)
   (issuer-string :initarg :issuer-string :initform nil
                  :reader certificate-issuer-string)
   (not-before :initarg :not-before :initform nil :reader certificate-not-before
               :documentation "Universal time.")
   (not-after :initarg :not-after :initform nil :reader certificate-not-after
              :documentation "Universal time.")
   (subject-alt-names :initarg :subject-alt-names :initform nil
                      :reader certificate-subject-alt-names
                      :documentation "List of (:dns \"x\"), (:ip \"1.2.3.4\"), (:email \"x\"), (:uri \"x\").")
   (key-usage :initarg :key-usage :initform nil :reader certificate-key-usage
              :documentation "E.g. (:digital-signature :key-encipherment).")
   (extended-key-usage :initarg :extended-key-usage :initform nil
                       :reader certificate-extended-key-usage
                       :documentation "E.g. (:server-auth); unknown purposes as dotted OID strings.")
   (ca :initarg :ca :initform nil :reader certificate-ca-p)
   (path-length :initarg :path-length :initform nil :reader certificate-path-length)
   (signature-algorithm :initarg :signature-algorithm :initform nil
                        :reader certificate-signature-algorithm)
   (signature-algorithm-oid :initarg :signature-algorithm-oid :initform nil
                            :reader certificate-signature-algorithm-oid)
   (public-key :initarg :public-key :initform nil :reader certificate-public-key))
  (:documentation "Parsed X.509 certificate. CERTIFICATE-DER holds the exact bytes."))

(defmethod print-object ((c certificate) stream)
  (print-unreadable-object (c stream :type t)
    (format stream "~a" (or (certificate-subject-string c) "?"))))

(defun certificate-dns-names (certificate)
  "DNS names from the subjectAltName extension."
  (loop for (type value) in (certificate-subject-alt-names certificate)
        when (eq type :dns) collect value))

(defun certificate-valid-at-p (certificate &optional (time (get-universal-time)))
  "True when TIME (universal time) is inside the validity period."
  (<= (certificate-not-before certificate) time (certificate-not-after certificate)))

(defun certificate-self-issued-p (certificate)
  "True when subject and issuer are the same name."
  (equal (certificate-subject certificate) (certificate-issuer certificate)))

;;; ---------------------------------------------------------------------------
;;; Backend generics
;;; ---------------------------------------------------------------------------

(defgeneric backend-decode-pem (backend octets)
  (:documentation "→ list of (label . der-octets), one per PEM block in OCTETS."))

(defgeneric backend-encode-pem (backend label der)
  (:documentation "→ PEM string for DER under LABEL (e.g. \"CERTIFICATE\")."))

(defgeneric backend-load-certificates (backend octets format)
  (:documentation "→ list of CERTIFICATE. FORMAT :pem, :der or :auto."))

(defgeneric backend-load-private-key (backend octets format password)
  (:documentation "→ PRIVATE-KEY from PKCS#8 (plain or encrypted), PKCS#1 or SEC1,
PEM or DER. Signal CRYPTO-PASSWORD-REQUIRED / CRYPTO-BAD-PASSWORD /
CRYPTO-FORMAT-ERROR."))

(defgeneric backend-load-public-key (backend octets format)
  (:documentation "→ PUBLIC-KEY from SubjectPublicKeyInfo PEM or DER."))

(defgeneric backend-encode-private-key (backend key encoding format password)
  (:documentation "ENCODING :pem (→ string) or :der (→ octets). FORMAT :pkcs8 or
:traditional. PASSWORD non-NIL → encrypted PKCS#8."))

(defgeneric backend-encode-public-key (backend key encoding)
  (:documentation "SubjectPublicKeyInfo as :pem string or :der octets."))

(defgeneric backend-make-certificate (backend &key subject issuer public-key signing-key
                                               serial-number not-before not-after
                                               subject-alt-names key-usage
                                               extended-key-usage ca path-length
                                               hash key-identifiers
                                               issuer-certificate)
  (:documentation "Build and sign an X.509 v3 certificate. → CERTIFICATE."))

(defgeneric backend-verify-certificate-signature (backend certificate public-key)
  (:documentation "T when PUBLIC-KEY verifies CERTIFICATE's signature, else signal
CRYPTO-AUTHENTICATION-ERROR."))

(defgeneric backend-load-pkcs12 (backend octets password)
  (:documentation "→ (values private-key certificate additional-certificates)."))

(defgeneric backend-encode-pkcs12 (backend private-key certificate ca-certificates
                                   password name)
  (:documentation "→ PKCS#12 octets."))

(defun %unsupported (what)
  (error 'crypto-unsupported
         :message (format nil "~a not implemented — load crypto-backend-openssl" what)))

(defmethod backend-decode-pem ((b crypto-backend) octets)
  (declare (ignore octets))
  (%unsupported "decode-pem"))

(defmethod backend-encode-pem ((b crypto-backend) label der)
  (declare (ignore label der))
  (%unsupported "encode-pem"))

(defmethod backend-load-certificates ((b crypto-backend) octets format)
  (declare (ignore octets format))
  (%unsupported "load-certificate"))

(defmethod backend-load-private-key ((b crypto-backend) octets format password)
  (declare (ignore octets format password))
  (%unsupported "load-private-key"))

(defmethod backend-load-public-key ((b crypto-backend) octets format)
  (declare (ignore octets format))
  (%unsupported "load-public-key"))

(defmethod backend-encode-private-key ((b crypto-backend) key encoding format password)
  (declare (ignore key encoding format password))
  (%unsupported "encode-private-key"))

(defmethod backend-encode-public-key ((b crypto-backend) key encoding)
  (declare (ignore key encoding))
  (%unsupported "encode-public-key"))

(defmethod backend-make-certificate ((b crypto-backend) &key &allow-other-keys)
  (%unsupported "make-certificate"))

(defmethod backend-verify-certificate-signature ((b crypto-backend) certificate public-key)
  (declare (ignore certificate public-key))
  (%unsupported "verify-certificate-signature"))

(defmethod backend-load-pkcs12 ((b crypto-backend) octets password)
  (declare (ignore octets password))
  (%unsupported "load-pkcs12"))

(defmethod backend-encode-pkcs12 ((b crypto-backend) private-key certificate
                                  ca-certificates password name)
  (declare (ignore private-key certificate ca-certificates password name))
  (%unsupported "encode-pkcs12"))

;;; ---------------------------------------------------------------------------
;;; Facade
;;; ---------------------------------------------------------------------------

(defun %input-octets (data)
  "DATA as octets: a pathname is read, a string (PEM text) is taken as ASCII."
  (etypecase data
    (pathname
     (with-open-file (in data :element-type '(unsigned-byte 8))
       (let ((buf (make-array (file-length in) :element-type '(unsigned-byte 8))))
         (read-sequence buf in)
         buf)))
    (string
     (let ((out (make-array (length data) :element-type '(unsigned-byte 8))))
       (loop for ch across data
             for i from 0
             for code = (char-code ch)
             do (if (< code 256)
                    (setf (aref out i) code)
                    (error 'crypto-format-error
                           :message "PEM text must be ASCII")))
       out))
    (vector (%octets data))))

(defun %read-password ()
  (format *query-io* "Password: ")
  (force-output *query-io*)
  (list (read-line *query-io*)))

(defmacro %with-password-restart ((password) &body body)
  "Run BODY; on error offer USE-PASSWORD, which sets PASSWORD and runs BODY again."
  (let ((new (gensym "PASSWORD")))
    `(loop
       (restart-case (return (progn ,@body))
         (use-password (,new)
           :report "Try again with a password."
           :test (lambda (c)
                   (or (null c)
                       (typep c '(or crypto-password-required crypto-bad-password))))
           :interactive %read-password
           (setf ,password ,new))))))

(defun use-password (password &optional condition)
  "Invoke the USE-PASSWORD restart with PASSWORD (string or octets)."
  (let ((r (find-restart 'use-password condition)))
    (if r
        (invoke-restart r password)
        (error 'crypto-key-error :message "no USE-PASSWORD restart is active"))))

(defun decode-pem (data &key (backend *crypto-backend*))
  "→ list of (label . der-octets), one per block in DATA (string, octets or pathname)."
  (backend-decode-pem (%ensure-backend backend) (%input-octets data)))

(defun encode-pem (label der &key (backend *crypto-backend*))
  "→ PEM string for DER octets under LABEL."
  (backend-encode-pem (%ensure-backend backend) label (%octets der)))

(defun load-certificates (data &key (format :auto) (backend *crypto-backend*))
  "→ list of CERTIFICATE from a PEM bundle or one DER certificate."
  (backend-load-certificates (%ensure-backend backend) (%input-octets data) format))

(defun load-certificate (data &key (format :auto) (backend *crypto-backend*))
  "→ the first CERTIFICATE in DATA (PEM or DER string, octets or pathname)."
  (let ((certs (load-certificates data :format format :backend backend)))
    (or (first certs)
        (error 'crypto-format-error :message "no certificate found"))))

(defun encode-certificate (certificate &key (encoding :pem) (backend *crypto-backend*))
  "ENCODING :pem → string, :der → octets."
  (ecase encoding
    (:der (certificate-der certificate))
    (:pem (encode-pem "CERTIFICATE" (certificate-der certificate) :backend backend))))

(defun certificate-fingerprint (certificate &key (algorithm :sha256)
                                                 (backend *crypto-backend*))
  "Digest of the certificate DER. → octets."
  (digest (certificate-der certificate) :algorithm algorithm :backend backend))

(defun load-private-key (data &key password (format :auto) (backend *crypto-backend*))
  "→ PRIVATE-KEY from PKCS#8 (also encrypted), PKCS#1 or SEC1, PEM or DER.
On CRYPTO-PASSWORD-REQUIRED / CRYPTO-BAD-PASSWORD the USE-PASSWORD restart
tries again with another password."
  (let ((backend (%ensure-backend backend))
        (octets (%input-octets data)))
    (%with-password-restart (password)
      (backend-load-private-key backend octets format password))))

(defun load-public-key (data &key (format :auto) (backend *crypto-backend*))
  "→ PUBLIC-KEY from SubjectPublicKeyInfo PEM or DER."
  (backend-load-public-key (%ensure-backend backend) (%input-octets data) format))

(defun encode-private-key (key &key (encoding :pem) (format :pkcs8) password
                                 (backend *crypto-backend*))
  "ENCODING :pem (string) or :der (octets); FORMAT :pkcs8 or :traditional.
With PASSWORD the result is encrypted PKCS#8 (AES-256-CBC, PBKDF2)."
  (check-type key private-key)
  (check-type encoding (member :pem :der))
  (check-type format (member :pkcs8 :traditional))
  (when (and password (eq format :traditional))
    (error 'crypto-unsupported :message "encrypted keys are PKCS#8 only"))
  (backend-encode-private-key (%ensure-backend backend) key encoding format password))

(defun encode-public-key (key &key (encoding :pem) (backend *crypto-backend*))
  "SubjectPublicKeyInfo as :pem string or :der octets."
  (check-type encoding (member :pem :der))
  (let ((key (if (typep key 'private-key) (private-key-public-key key) key)))
    (check-type key public-key)
    (backend-encode-public-key (%ensure-backend backend) key encoding)))

(defun make-certificate (&key subject (issuer subject) public-key signing-key
                           serial-number (not-before (get-universal-time))
                           (days 365) (not-after (+ not-before (* days 86400)))
                           subject-alt-names key-usage extended-key-usage
                           ca path-length hash (key-identifiers t)
                           (backend *crypto-backend*))
  "Build an X.509 v3 certificate for PUBLIC-KEY signed by SIGNING-KEY.
SUBJECT: alist ((\"C\" . \"US\") (\"CN\" . \"example.com\")). ISSUER: a name
alist, or the issuer's CERTIFICATE (gives the authority key identifier too).
SUBJECT-ALT-NAMES: ((:dns \"x\") (:ip \"127.0.0.1\") (:email \"x\") (:uri \"x\")).
SERIAL-NUMBER NIL → random. HASH NIL → CERTIFICATE-HASH-FOR-KEY of SIGNING-KEY
(SHA-384 for P-384, SHA-512 for P-521, else SHA-256). HASH is ignored for
Ed25519 / Ed448 / ML-DSA / SLH-DSA keys."
  (unless subject
    (error 'crypto-error :message "make-certificate requires :subject"))
  (check-type public-key public-key)
  (check-type signing-key private-key)
  (backend-make-certificate (%ensure-backend backend)
                            :subject subject
                            :issuer (if (typep issuer 'certificate)
                                        (certificate-subject issuer)
                                        issuer)
                            :issuer-certificate (when (typep issuer 'certificate)
                                                  issuer)
                            :public-key public-key :signing-key signing-key
                            :serial-number serial-number
                            :not-before not-before :not-after not-after
                            :subject-alt-names subject-alt-names
                            :key-usage key-usage
                            :extended-key-usage extended-key-usage
                            :ca ca :path-length path-length
                            :hash (or hash (certificate-hash-for-key signing-key))
                            :key-identifiers key-identifiers))

(defun make-self-signed-certificate (private-key &rest args &key subject
                                     &allow-other-keys)
  "MAKE-CERTIFICATE with issuer = subject, signed by PRIVATE-KEY itself."
  (check-type private-key private-key)
  (apply #'make-certificate :subject subject :issuer subject
                            :public-key (private-key-public-key private-key)
                            :signing-key private-key
                            args))

(defun verify-certificate-signature (certificate issuer &key (backend *crypto-backend*))
  "T when CERTIFICATE was signed by ISSUER (a CERTIFICATE or PUBLIC-KEY).
Signals CRYPTO-AUTHENTICATION-ERROR otherwise. No chain or date checks."
  (let ((key (if (typep issuer 'certificate) (certificate-public-key issuer) issuer)))
    (check-type key public-key)
    (backend-verify-certificate-signature (%ensure-backend backend) certificate key)))

(defun load-pkcs12 (data &key password (backend *crypto-backend*))
  "→ (values private-key certificate additional-certificates) from a PKCS#12
bundle. USE-PASSWORD restart as in LOAD-PRIVATE-KEY."
  (let ((backend (%ensure-backend backend))
        (octets (%input-octets data)))
    (%with-password-restart (password)
      (backend-load-pkcs12 backend octets password))))

(defun encode-pkcs12 (&key private-key certificate ca-certificates password name
                        (backend *crypto-backend*))
  "→ PKCS#12 octets (AES-256-CBC, PBKDF2 when PASSWORD is given)."
  (backend-encode-pkcs12 (%ensure-backend backend) private-key certificate
                         ca-certificates password name))
