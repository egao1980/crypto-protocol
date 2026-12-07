(in-package #:crypto-protocol)

;;; X.509 v3 certificates (RFC 5280) and PKCS#10 requests (RFC 2986) on
;;; asn1-pkix. Parsing is pure Lisp; building and checking signatures call the
;;; backend's BACKEND-SIGN / BACKEND-VERIFY / BACKEND-DIGEST.

;;; ---------------------------------------------------------------------------
;;; Extensions
;;; ---------------------------------------------------------------------------

(defparameter +key-usage-names+
  '((:non-repudiation . :content-commitment))
  "asn1-pkix bit names that crypto-protocol spells differently (RFC 5280 renamed
nonRepudiation to contentCommitment).")

(defun %key-usage-keyword (bit)
  (or (cdr (assoc bit +key-usage-names+)) bit))

(defun %key-usage-bit (keyword)
  (or (car (rassoc keyword +key-usage-names+)) keyword))

(defun %find-extension (extensions name)
  (find (%oid name) extensions :key (lambda (e) (getf e :extn-id)) :test #'string=))

(defun %extension-value (extensions name type)
  (let ((e (%find-extension extensions name)))
    (and e (values (%decode type (getf e :extn-value)) t))))

(defun %ip-text (octets)
  (%expect (member (length octets) '(4 16)) "IP address SAN of ~d octets" (length octets))
  (ip-protocol:ip-string
   (make-instance (if (= 4 (length octets)) 'ip-protocol:ipv4-address 'ip-protocol:ipv6-address)
                  :value (%octets-int octets))))

(defun %ip-octets (ip)
  (let ((ip (if (typep ip 'ip-protocol:ip-address)
                ip
                (handler-case (ip-protocol:parse-ip ip)
                  (ip-protocol:ip-error (c)
                    (error 'crypto-error :cause c
                                         :message (format nil "bad IP address ~s" ip)))))))
    (%int-octets (ip-protocol:ip-integer ip) (if (= 4 (ip-protocol:ip-version ip)) 4 16))))

(defun %general-name (g)
  "(alternative value) from asn1-pkix → crypto-protocol SAN entry."
  (destructuring-bind (kind value) g
    (case kind
      (:dns-name (list :dns value))
      (:rfc822-name (list :email value))
      (:uniform-resource-identifier (list :uri value))
      (:ip-address (list :ip (%ip-text value)))
      (:directory-name (list :directory-name (%name-string value)))
      (:registered-id (list :registered-id value))
      (:other-name (list :other-name (getf value :type-id)))
      (t (list :other kind)))))

(defun %general-name-value (entry)
  (destructuring-bind (type value) entry
    (ecase type
      (:dns (list :dns-name value))
      (:email (list :rfc822-name value))
      (:uri (list :uniform-resource-identifier value))
      (:ip (list :ip-address (%ip-octets value))))))

(defun %eku-name (oid)
  (let ((name (asn1:oid-name oid)))
    (if (member name '(:server-auth :client-auth :code-signing :email-protection
                       :time-stamping :ocsp-signing :any-extended-key-usage))
        name
        oid)))

(defun %check-extensions (extensions)
  (let ((seen '()))
    (dolist (e extensions)
      (%expect (not (member (getf e :extn-id) seen :test #'string=))
               "extension ~a appears twice" (getf e :extn-id))
      (push (getf e :extn-id) seen))))

(defun %extension-fields (extensions)
  "Plist of the parsed extension fields for CERTIFICATE / CSR initargs."
  (%check-extensions extensions)
  (let ((bc (%extension-value extensions :basic-constraints 'asn1-pkix:basic-constraints)))
    (list :subject-alt-names
          (mapcar #'%general-name
                  (%extension-value extensions :subject-alt-name 'asn1-pkix:general-names))
          :key-usage (mapcar #'%key-usage-keyword
                             (%extension-value extensions :key-usage 'asn1-pkix:key-usage))
          :extended-key-usage (mapcar #'%eku-name
                                      (%extension-value extensions :extended-key-usage
                                                        'asn1-pkix:extended-key-usage))
          :ca (and (getf bc :ca) t)
          :path-length (and (getf bc :ca) (getf bc :path-len-constraint))
          :extensions (loop for e in extensions
                            collect (list (getf e :extn-id) (getf e :critical)
                                          (getf e :extn-value))))))

;;; ---------------------------------------------------------------------------
;;; Parsing
;;; ---------------------------------------------------------------------------

(defun %signature-algorithm-name (algorithm-identifier)
  (let ((oid (getf algorithm-identifier :algorithm)))
    (or (asn1:oid-name oid) oid)))

(defun %parse-certificate (der)
  "CERTIFICATE for DER octets (untrusted)."
  (with-untrusted-input ()
    (let* ((der (%octets der))
           (c (%decode 'asn1-pkix:certificate der))
           (tbs-captured (getf c :tbs-certificate))
           (tbs (asn1:captured-value tbs-captured))
           (spki (getf tbs :subject-public-key-info))
           (sig-alg (getf c :signature-algorithm))
           (validity (getf tbs :validity)))
      (%expect (member (getf tbs :version) '(0 1 2)) "certificate version ~s"
               (getf tbs :version))
      (apply #'make-instance 'certificate
             :der der
             :tbs-der (asn1:captured-der tbs-captured)
             :signature (asn1:bit-string-octets (getf c :signature-value))
             :version (1+ (getf tbs :version))
             :serial-number (getf tbs :serial-number)
             :subject (%name-alist (getf tbs :subject))
             :subject-string (%name-string (getf tbs :subject))
             :issuer (%name-alist (getf tbs :issuer))
             :issuer-string (%name-string (getf tbs :issuer))
             :not-before (%time-value (getf validity :not-before))
             :not-after (%time-value (getf validity :not-after))
             :signature-algorithm (%signature-algorithm-name sig-alg)
             :signature-algorithm-oid (getf sig-alg :algorithm)
             :public-key (%public-key-from-spki-value
                          spki (%encode 'asn1-pkix:subject-public-key-info spki))
             (%extension-fields (getf tbs :extensions))))))

(defmethod backend-load-certificates ((b crypto-backend) octets format)
  (let ((format (if (eq format :auto) (if (%pem-p octets) :pem :der) format)))
    (ecase format
      (:der (list (%parse-certificate octets)))
      (:pem (loop for (label nil der) in (%pem-blocks octets)
                  when (member label '("CERTIFICATE" "X509 CERTIFICATE") :test #'string=)
                    collect (%parse-certificate der))))))

;;; ---------------------------------------------------------------------------
;;; Signatures
;;; ---------------------------------------------------------------------------

(defun %verify-signed (backend algorithm-identifier tbs bits key what)
  "T when KEY verifies BITS (the signature BIT STRING) over TBS, else
CRYPTO-AUTHENTICATION-ERROR."
  (let ((scheme (%signature-scheme algorithm-identifier key))
        (sig (asn1:bit-string-octets bits)))
    (flet ((bad () (error 'crypto-authentication-error
                          :message (format nil "~a signature does not verify" what))))
      (unless (zerop (asn1:bit-string-unused-bits bits)) (bad))
      (when (rassoc scheme +ecdsa-algorithms+)
        (setf sig (handler-case (ecdsa-der-to-raw sig (%curve-octets (key-curve key)))
                    (crypto-format-error () (bad)))))
      (handler-case (backend-verify backend scheme key tbs sig)
        (crypto-authentication-error () (bad))))))

(defun %sign-tbs (backend signing-key hash tbs-der)
  "→ (values algorithm-identifier signature-bit-string)."
  (multiple-value-bind (algid scheme) (%signing-algorithm-identifier signing-key hash)
    (let ((sig (backend-sign backend scheme signing-key tbs-der)))
      (values algid
              (asn1:make-bit-string (if (rassoc scheme +ecdsa-algorithms+)
                                        (ecdsa-raw-to-der sig)
                                        sig))))))

(defmethod backend-verify-certificate-signature ((b crypto-backend) certificate public-key)
  (let* ((c (with-untrusted-input ()
              (%decode 'asn1-pkix:certificate (certificate-der certificate))))
         (tbs (getf c :tbs-certificate))
         (outer (getf c :signature-algorithm)))
    (unless (equalp (%encode 'asn1-pkix:algorithm-identifier outer)
                    (%encode 'asn1-pkix:algorithm-identifier
                             (getf (asn1:captured-value tbs) :signature)))
      (error 'crypto-authentication-error
             :message "signature algorithm differs inside and outside the TBS"))
    (%verify-signed b outer (asn1:captured-der tbs) (getf c :signature-value) public-key
                    "certificate")))

;;; ---------------------------------------------------------------------------
;;; Building
;;; ---------------------------------------------------------------------------

(defun %random-serial (backend)
  ;; 159 bits, positive and non-zero (RFC 5280 4.1.2.2).
  (max 1 (ldb (byte 159 0) (%octets-int (backend-random-bytes backend 20)))))

(defun %key-identifier (backend public-key)
  "RFC 5280 4.2.1.2 method 1: SHA-1 of the subjectPublicKey bits."
  (backend-digest backend :sha1 (%spki-key-octets public-key)))

(defun %extension (name critical type value)
  (list :extn-id (%oid name) :critical critical :extn-value (%encode type value)))

(defun %eku-oid (usage)
  (if (stringp usage)
      usage
      (handler-case (asn1:oid-from-name usage)
        (asn1:asn1-unknown-oid-name ()
          (error 'crypto-error
                 :message (format nil "unknown extended key usage ~s" usage))))))

(defun %request-extensions (backend public-key &key subject-alt-names key-usage
                                                    extended-key-usage (ca nil ca-p)
                                                    path-length key-identifiers
                                                    authority-key-id)
  (remove
   nil
   (list (when ca-p
           (%extension :basic-constraints t 'asn1-pkix:basic-constraints
                       (if ca
                           (append (list :ca t)
                                   (when path-length (list :path-len-constraint path-length)))
                           '())))
         (when key-usage
           (%extension :key-usage t 'asn1-pkix:key-usage
                       (loop for u in key-usage
                             for bit = (%key-usage-bit u)
                             do (unless (member bit '(:digital-signature :non-repudiation
                                                      :key-encipherment :data-encipherment
                                                      :key-agreement :key-cert-sign :crl-sign
                                                      :encipher-only :decipher-only))
                                  (error 'crypto-error
                                         :message (format nil "unknown key usage ~s" u)))
                             collect bit)))
         (when extended-key-usage
           (%extension :extended-key-usage nil 'asn1-pkix:extended-key-usage
                       (mapcar #'%eku-oid extended-key-usage)))
         (when subject-alt-names
           (%extension :subject-alt-name nil 'asn1-pkix:general-names
                       (mapcar #'%general-name-value subject-alt-names)))
         (when key-identifiers
           (%extension :subject-key-identifier nil 'asn1-pkix:subject-key-identifier
                       (%key-identifier backend public-key)))
         (when authority-key-id
           (%extension :authority-key-identifier nil 'asn1-pkix:authority-key-identifier
                       (list :key-identifier authority-key-id))))))

(defun %authority-key-id (backend issuer-certificate)
  (let ((ski (find (%oid :subject-key-identifier)
                   (certificate-extensions issuer-certificate) :key #'first :test #'string=)))
    (if ski
        (with-untrusted-input () (%decode 'asn1-pkix:subject-key-identifier (third ski)))
        (%key-identifier backend (certificate-public-key issuer-certificate)))))

(defun %spki-value (public-key)
  (with-untrusted-input ()
    (%decode 'asn1-pkix:subject-public-key-info (key-der public-key))))

(defmethod backend-make-certificate ((b crypto-backend)
                                     &key subject issuer public-key signing-key
                                       serial-number not-before not-after
                                       subject-alt-names key-usage
                                       extended-key-usage ca path-length
                                       (hash :sha256) (key-identifiers t)
                                       issuer-certificate)
  (%check-der-key public-key)
  (let* ((self (and (null issuer-certificate) (equal subject issuer)))
         (extensions (%request-extensions
                      b public-key
                      :subject-alt-names subject-alt-names :key-usage key-usage
                      :extended-key-usage extended-key-usage :ca ca
                      :path-length path-length :key-identifiers key-identifiers
                      :authority-key-id (and key-identifiers
                                             (cond (issuer-certificate
                                                    (%authority-key-id b issuer-certificate))
                                                   (self (%key-identifier b public-key)))))))
    (multiple-value-bind (algid) (%signing-algorithm-identifier signing-key hash)
      (let* ((tbs (list :version 2
                        :serial-number (or serial-number (%random-serial b))
                        :signature algid
                        :issuer (%name-value issuer)
                        :validity (list :not-before (%x509-time not-before)
                                        :not-after (%x509-time not-after))
                        :subject (%name-value subject)
                        :subject-public-key-info (%spki-value public-key)
                        :extensions extensions))
             (tbs-der (%encode 'asn1-pkix:tbs-certificate tbs)))
        (multiple-value-bind (algid bits) (%sign-tbs b signing-key hash tbs-der)
          (%parse-certificate
           (%encode 'asn1-pkix:certificate
                    (list :tbs-certificate tbs :signature-algorithm algid
                          :signature-value bits))))))))

;;; ---------------------------------------------------------------------------
;;; PKCS#10 certificate signing requests
;;; ---------------------------------------------------------------------------

(defclass csr ()
  ((der :initarg :der :reader csr-der)
   (subject :initarg :subject :reader csr-subject)
   (subject-string :initarg :subject-string :reader csr-subject-string)
   (public-key :initarg :public-key :reader csr-public-key)
   (subject-alt-names :initarg :subject-alt-names :initform nil :reader csr-subject-alt-names)
   (key-usage :initarg :key-usage :initform nil :reader csr-key-usage)
   (extended-key-usage :initarg :extended-key-usage :initform nil
                       :reader csr-extended-key-usage)
   (extensions :initarg :extensions :initform nil :reader csr-extensions)
   (signature-algorithm :initarg :signature-algorithm :reader csr-signature-algorithm)
   (signature-algorithm-oid :initarg :signature-algorithm-oid
                            :reader csr-signature-algorithm-oid))
  (:documentation "Parsed PKCS#10 certificate signing request. CSR-DER holds the bytes."))

(defmethod print-object ((c csr) stream)
  (print-unreadable-object (c stream :type t)
    (format stream "~a" (csr-subject-string c))))

(defun %parse-csr (der)
  (with-untrusted-input ()
    (let* ((der (%octets der))
           (r (%decode 'asn1-pkix:certification-request der))
           (info (asn1:captured-value (getf r :certification-request-info)))
           (spki (getf info :subject-pk-info))
           (sig-alg (getf r :signature-algorithm))
           (ext-request (find (%oid :extension-request) (getf info :attributes)
                              :key (lambda (a) (getf a :type)) :test #'string=))
           (extensions (when ext-request
                         (%expect (= 1 (length (getf ext-request :values)))
                                  "extensionRequest with ~d values"
                                  (length (getf ext-request :values)))
                         (asn1:node-to-value 'asn1-pkix:extensions
                                             (first (getf ext-request :values)))))
           (fields (%extension-fields extensions)))
      (%expect (eql 0 (getf info :version)) "CSR version ~s" (getf info :version))
      (make-instance 'csr
                     :der der
                     :subject (%name-alist (getf info :subject))
                     :subject-string (%name-string (getf info :subject))
                     :public-key (%public-key-from-spki-value
                                  spki (%encode 'asn1-pkix:subject-public-key-info spki))
                     :subject-alt-names (getf fields :subject-alt-names)
                     :key-usage (getf fields :key-usage)
                     :extended-key-usage (getf fields :extended-key-usage)
                     :extensions (getf fields :extensions)
                     :signature-algorithm (%signature-algorithm-name sig-alg)
                     :signature-algorithm-oid (getf sig-alg :algorithm)))))

(defun make-csr (private-key &key subject subject-alt-names key-usage extended-key-usage
                               hash (backend *crypto-backend*))
  "PKCS#10 request for PRIVATE-KEY's public key, signed by it. SUBJECT and
SUBJECT-ALT-NAMES as in MAKE-CERTIFICATE; the extensions go in an
extensionRequest attribute. → CSR."
  (check-type private-key private-key)
  (let* ((backend (%ensure-backend backend))
         (hash (or hash (certificate-hash-for-key private-key)))
         (public-key (private-key-public-key private-key backend))
         (extensions (%request-extensions backend public-key
                                          :subject-alt-names subject-alt-names
                                          :key-usage key-usage
                                          :extended-key-usage extended-key-usage))
         (info (list :version 0
                     :subject (%name-value subject)
                     :subject-pk-info (%spki-value public-key)
                     :attributes
                     (when extensions
                       (list (list :type (%oid :extension-request)
                                   :values (list (asn1:value-to-node 'asn1-pkix:extensions
                                                                     extensions)))))))
         (info-der (%encode 'asn1-pkix:certification-request-info info)))
    (multiple-value-bind (algid bits) (%sign-tbs backend private-key hash info-der)
      (%parse-csr (%encode 'asn1-pkix:certification-request
                           (list :certification-request-info info
                                 :signature-algorithm algid :signature bits))))))

(defun load-csr (data &key (format :auto))
  "→ CSR from PEM (CERTIFICATE REQUEST) or DER: string, octets or pathname."
  (let* ((octets (%input-octets data))
         (format (if (eq format :auto) (if (%pem-p octets) :pem :der) format)))
    (ecase format
      (:der (%parse-csr octets))
      (:pem (let ((block (find-if (lambda (b) (member (first b) '("CERTIFICATE REQUEST"
                                                                  "NEW CERTIFICATE REQUEST")
                                                      :test #'string=))
                                  (%pem-blocks octets))))
              (unless block (%format-error "no certificate request found"))
              (%parse-csr (third block)))))))

(defun encode-csr (csr &key (encoding :pem))
  "ENCODING :pem → string, :der → octets."
  (ecase encoding
    (:der (csr-der csr))
    (:pem (%encode-pem "CERTIFICATE REQUEST" (csr-der csr)))))

(defun verify-csr-signature (csr &key (backend *crypto-backend*))
  "T when the request is signed by the key it names (proof of possession), else
CRYPTO-AUTHENTICATION-ERROR."
  (let ((r (with-untrusted-input ()
             (%decode 'asn1-pkix:certification-request (csr-der csr)))))
    (%verify-signed (%ensure-backend backend) (getf r :signature-algorithm)
                    (asn1:captured-der (getf r :certification-request-info))
                    (getf r :signature) (csr-public-key csr) "CSR")))
