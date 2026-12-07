(in-package #:crypto-protocol)

;;; PKCS#12 (RFC 7292) on asn1-pkix. Read: password MAC (SHA-1 / SHA-2 HMAC
;;; with the PKCS#12 KDF), PBES2 or PKCS#12 3DES bags, plain and shrouded key
;;; bags, certificate bags. Write: what OpenSSL 3 and PyCA write by default
;;; (PBES2 AES-256-CBC + PBKDF2-HMAC-SHA256 bags, HMAC-SHA256 MAC).

(defparameter +mac-hashes+ '(:sha1 :sha224 :sha256 :sha384 :sha512))

(defun %content-octets (content-info)
  "OCTET STRING inside a :data CONTENT-INFO."
  (%expect (%oid= (getf content-info :content-type) :data) "PKCS#7 content is not data")
  (let ((node (getf content-info :content)))
    (%expect (and node (eq (asn1:node-type node) :octet-string))
             "PKCS#7 data without an OCTET STRING")
    (asn1:node-value node)))

(defun %mac-ok-p (backend mac-data content password)
  (let* ((digest-info (getf mac-data :mac))
         (hash (asn1:oid-name (getf (getf digest-info :digest-algorithm) :algorithm)))
         (iterations (%check-iterations (getf mac-data :iterations))))
    (unless (member hash +mac-hashes+)
      (error 'crypto-unsupported
             :message (format nil "PKCS#12 MAC algorithm ~a"
                              (getf (getf digest-info :digest-algorithm) :algorithm))))
    (let ((key (backend-pkcs12-kdf backend hash password (getf mac-data :mac-salt) 3
                                   iterations (%hash-sizes hash))))
      (%constant-time-equal (backend-hmac backend hash key content)
                            (getf digest-info :digest)))))

(defun %check-mac (backend pfx content password)
  "→ the password that verifies the MAC: PASSWORD, or when it is NIL the empty
password (BMP or absent) the file was made with."
  (let ((mac-data (getf pfx :mac-data)))
    (cond ((null mac-data) password)
          (password
           (unless (%mac-ok-p backend mac-data content (%bmp-password password))
             (error 'crypto-bad-password :message "PKCS#12 MAC does not verify"))
           password)
          ((%mac-ok-p backend mac-data content (%bmp-password "")) "")
          ((%mac-ok-p backend mac-data content (make-array 0 :element-type '(unsigned-byte 8)))
           "")
          (t (error 'crypto-password-required
                    :message "the PKCS#12 bundle needs a password")))))

(defun %bag-attribute (bag name)
  (let ((a (find (%oid name) (getf bag :bag-attributes)
                 :key (lambda (a) (getf a :type)) :test #'string=)))
    (and a (first (getf a :values)))))

(defun %collect-bags (backend bags password keys certs)
  "Push (key . local-key-id) onto KEYS and (der . local-key-id) onto CERTS."
  (dolist (bag bags)
    (let* ((id (asn1:oid-name (getf bag :bag-id)))
           (value (getf bag :bag-value))
           (key-id-node (%bag-attribute bag :local-key-id))
           (key-id (and key-id-node (eq (asn1:node-type key-id-node) :octet-string)
                        (asn1:node-value key-id-node))))
      (case id
        (:key-bag
         (push (cons (%private-key-from-pkcs8 (asn1:encode-der value)) key-id) (car keys)))
        (:pkcs8-shrouded-key-bag
         (unless password
           (error 'crypto-password-required :message "the PKCS#12 key is encrypted"))
         (let ((v (asn1:node-to-value 'asn1-pkix:encrypted-private-key-info value)))
           (push (cons (let ((plain (%pbe-decrypt backend (getf v :encryption-algorithm)
                                                  (getf v :encrypted-data) password)))
                         (handler-case (%private-key-from-pkcs8 plain)
                           (crypto-format-error ()
                             (error 'crypto-bad-password
                                    :message "the PKCS#12 key did not decrypt"))))
                       key-id)
                 (car keys))))
        (:cert-bag
         (let ((c (asn1:node-to-value 'asn1-pkix:cert-bag value)))
           (when (%oid= (getf c :cert-id) :x509-certificate)
             (let ((node (getf c :cert-value)))
               (%expect (eq (asn1:node-type node) :octet-string) "certificate bag without DER")
               (push (cons (asn1:node-value node) key-id) (car certs))))))
        (:safe-contents-bag
         (%collect-bags backend (asn1:node-to-value 'asn1-pkix:safe-contents value)
                        password keys certs))))))

(defmethod backend-load-pkcs12 ((b crypto-backend) octets password)
  (let* ((pfx (with-untrusted-input () (%decode 'asn1-pkix:pfx octets :mode :ber)))
         (content (with-untrusted-input ()
                    (%expect (eql 3 (getf pfx :version)) "PKCS#12 version ~s"
                             (getf pfx :version))
                    (%content-octets (getf pfx :auth-safe))))
         (password (%check-mac b pfx content password))
         (keys (list nil))
         (certs (list nil)))
    (with-untrusted-input ()
      (dolist (ci (%decode 'asn1-pkix:authenticated-safe content :mode :ber))
        (let ((type (asn1:oid-name (getf ci :content-type))))
          (case type
            (:data
             (%collect-bags b (%decode 'asn1-pkix:safe-contents (%content-octets ci) :mode :ber)
                            password keys certs))
            (:encrypted-data
             (unless password
               (error 'crypto-password-required :message "the PKCS#12 bundle is encrypted"))
             (let* ((node (getf ci :content))
                    (ed (asn1:node-to-value 'asn1-pkix:encrypted-data node :mode :ber))
                    (eci (getf ed :encrypted-content-info))
                    (data (getf eci :encrypted-content)))
               (%expect data "PKCS#12 encrypted data without content")
               (let ((plain (%pbe-decrypt b (getf eci :content-encryption-algorithm)
                                          data password)))
                 (%collect-bags b (handler-case
                                      (with-untrusted-input ()
                                        (%decode 'asn1-pkix:safe-contents plain :mode :ber))
                                    (crypto-format-error ()
                                      (error 'crypto-bad-password
                                             :message "the PKCS#12 bundle did not decrypt")))
                                password keys certs))))
            (t (error 'crypto-unsupported
                      :message (format nil "PKCS#12 content type ~a"
                                       (getf ci :content-type))))))))
    (let* ((keys (reverse (car keys)))
           (certs (mapcar (lambda (c) (cons (%parse-certificate (car c)) (cdr c)))
                          (reverse (car certs))))
           (key (car (first keys)))
           (key-id (cdr (first keys)))
           (mine (and key
                      (or (and key-id (find key-id certs :key #'cdr :test #'equalp))
                          (let ((spki (key-der (private-key-public-key key b))))
                            (find-if (lambda (c) (equalp spki (key-der (certificate-public-key
                                                                        (car c)))))
                                     certs))))))
      (values key
              (car mine)
              (mapcar #'car (remove mine certs))))))

;;; Writing

(defun %bmp-node (string)
  (asn1:make-node :bmp-string string))

(defun %bag-attributes (name key-id)
  (append (when name
            (list (list :type (%oid :friendly-name) :values (list (%bmp-node name)))))
          (when key-id
            (list (list :type (%oid :local-key-id)
                        :values (list (asn1:make-node :octet-string key-id)))))))

(defun %cert-bag (certificate attributes)
  (append (list :bag-id (%oid :cert-bag)
                :bag-value (asn1:value-to-node
                            'asn1-pkix:cert-bag
                            (list :cert-id (%oid :x509-certificate)
                                  :cert-value (asn1:make-node :octet-string
                                                              (certificate-der certificate)))))
          (when attributes (list :bag-attributes attributes))))

(defun %data-content-info (octets)
  (list :content-type (%oid :data) :content (asn1:make-node :octet-string octets)))

(defmethod backend-encode-pkcs12 ((b crypto-backend) private-key certificate ca-certificates
                                  password name)
  (with-asn1-building ()
    (let* ((key-id (and private-key certificate
                        (backend-digest b :sha1 (certificate-der certificate))))
           (cert-bags (append (when certificate
                                (list (%cert-bag certificate (%bag-attributes name key-id))))
                              (loop for c in ca-certificates collect (%cert-bag c nil))))
           (safes
             (append
              (when cert-bags
                (let ((der (%encode 'asn1-pkix:safe-contents cert-bags)))
                  (list
                   (if password
                       (multiple-value-bind (alg ct) (%pbes2-encrypt b der password)
                         (list :content-type (%oid :encrypted-data)
                               :content (asn1:value-to-node
                                         'asn1-pkix:encrypted-data
                                         (list :version 0
                                               :encrypted-content-info
                                               (list :content-type (%oid :data)
                                                     :content-encryption-algorithm alg
                                                     :encrypted-content ct)))))
                       (%data-content-info der)))))
              (when private-key
                (%check-der-key private-key)
                (list
                 (%data-content-info
                  (%encode 'asn1-pkix:safe-contents
                           (list
                            (append
                             (if password
                                 (multiple-value-bind (alg ct)
                                     (%pbes2-encrypt b (key-der private-key) password)
                                   (list :bag-id (%oid :pkcs8-shrouded-key-bag)
                                         :bag-value (asn1:value-to-node
                                                     'asn1-pkix:encrypted-private-key-info
                                                     (list :encryption-algorithm alg
                                                           :encrypted-data ct))))
                                 (list :bag-id (%oid :key-bag)
                                       :bag-value (asn1:decode-der (key-der private-key))))
                             (let ((attrs (%bag-attributes name key-id)))
                               (when attrs (list :bag-attributes attrs)))))))))))
           (content (%encode 'asn1-pkix:authenticated-safe safes))
           (mac-data
             (when password
               (let* ((salt (backend-random-bytes b 8))
                      (iterations 2048)
                      (key (backend-pkcs12-kdf b :sha256 (%bmp-password password) salt 3
                                               iterations 32)))
                 (list :mac (list :digest-algorithm (list :algorithm (%oid :sha256)
                                                          :parameters (%null-node))
                                  :digest (backend-hmac b :sha256 key content))
                       :mac-salt salt
                       :iterations iterations)))))
      (%encode 'asn1-pkix:pfx
               (append (list :version 3 :auth-safe (%data-content-info content))
                       (when mac-data (list :mac-data mac-data)))))))
