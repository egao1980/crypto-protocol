(in-package #:crypto-protocol/tests)

;;; Building certificates, CSRs and PKCS#12 with the fake backend: the
;;; structure (extensions, names, signature plumbing) is the protocol's own.

(defun %ca-and-leaf ()
  (let* ((ca-key (crypto-protocol:load-private-key (fixture "pyca/ca-key.pem")))
         (leaf-key (crypto-protocol:load-private-key (fixture "pyca/ec-key.pem")))
         (nb (encode-universal-time 0 0 0 1 6 2026 0))
         (ca (crypto-protocol:make-self-signed-certificate
              ca-key :subject '(("C" . "NL") ("O" . "Lisp, Ünïcode") ("CN" . "Lisp CA"))
                     :ca t :path-length 0 :key-usage '(:key-cert-sign :crl-sign)
                     :serial-number 1 :not-before nb :days 3650))
         (leaf (crypto-protocol:make-certificate
                :subject '(("CN" . "leaf.test")) :issuer ca
                :public-key (crypto-protocol:private-key-public-key leaf-key)
                :signing-key ca-key :serial-number #xABCDEF0123456789
                :not-before nb :days 30
                :subject-alt-names '((:dns "leaf.test") (:ip "192.0.2.1") (:ip "2001:db8::1")
                                     (:email "ops@leaf.test") (:uri "https://leaf.test/"))
                :key-usage '(:digital-signature :content-commitment)
                :extended-key-usage '(:server-auth "1.3.6.1.4.1.99999.1"))))
    (values ca leaf ca-key leaf-key nb)))

(deftest build-ca-and-leaf
  (with-fake
    (multiple-value-bind (ca leaf ca-key leaf-key nb) (%ca-and-leaf)
      (declare (ignore leaf-key))
      (ok (crypto-protocol:certificate-ca-p ca))
      (ok (eql 0 (crypto-protocol:certificate-path-length ca)))
      (ok (equal "CN=Lisp CA,O=Lisp\\, Ünïcode,C=NL" (crypto-protocol:certificate-subject-string ca)))
      (ok (eq :ecdsa-with-sha384 (crypto-protocol:certificate-signature-algorithm ca))
          "P-384 CA key → ECDSA-SHA384 by default")
      (ok (= nb (crypto-protocol:certificate-not-before leaf)))
      (ok (= (+ nb (* 30 86400)) (crypto-protocol:certificate-not-after leaf)))
      (ok (= #xABCDEF0123456789 (crypto-protocol:certificate-serial-number leaf)))
      (ok (equal '((:dns "leaf.test") (:ip "192.0.2.1") (:ip "2001:db8::1")
                   (:email "ops@leaf.test") (:uri "https://leaf.test/"))
                 (crypto-protocol:certificate-subject-alt-names leaf)))
      (ok (equal '(:digital-signature :content-commitment)
                 (crypto-protocol:certificate-key-usage leaf)))
      (ok (equal '(:server-auth "1.3.6.1.4.1.99999.1")
                 (crypto-protocol:certificate-extended-key-usage leaf)))
      (ok (not (crypto-protocol:certificate-ca-p leaf)))
      (ok (equal (crypto-protocol:certificate-subject ca) (crypto-protocol:certificate-issuer leaf)))
      (ok (equal '("2.5.29.19" "2.5.29.15" "2.5.29.37" "2.5.29.17" "2.5.29.14" "2.5.29.35")
                 (mapcar #'first (crypto-protocol:certificate-extensions leaf))))
      (let ((ski (third (find "2.5.29.14" (crypto-protocol:certificate-extensions ca)
                              :key #'first :test #'string=)))
            (aki (third (find "2.5.29.35" (crypto-protocol:certificate-extensions leaf)
                              :key #'first :test #'string=))))
        (ok (search (subseq ski 2) aki) "leaf AKI = CA SKI"))
      (ok (crypto-protocol:verify-certificate-signature leaf ca))
      (ok (crypto-protocol:verify-certificate-signature ca ca))
      (ok (signals (crypto-protocol:verify-certificate-signature leaf leaf)
                   'crypto-protocol:crypto-error))
      (let ((pem (crypto-protocol:encode-certificate leaf)))
        (ok (equalp (crypto-protocol:certificate-der leaf)
                    (crypto-protocol:certificate-der (crypto-protocol:load-certificate pem)))))
      ;; one flipped bit in the TBS
      (let ((der (copy-seq (crypto-protocol:certificate-der leaf))))
        (let ((i (search (map (quote vector) (function char-code) "leaf.test") der)))
          (setf (aref der i) (char-code #\m)))
        (ok (signals (crypto-protocol:verify-certificate-signature
                      (crypto-protocol:load-certificate der) ca)
                     'crypto-protocol:crypto-authentication-error)))
      (ok (signals (crypto-protocol:make-certificate :subject '(("CN" . "x")) :public-key ca-key
                                                     :signing-key ca-key)
                   'type-error)))))

(defun %retag-first (der from to)
  "DER with the tag octet FROM in front of the value #04024869 set to TO."
  (let ((at (search (stack-encoding:encode "#04024869" :encoding :utf-8) der)))
    (assert (and at (= from (aref der (- at 2)))))
    (let ((copy (copy-seq der)))
      (setf (aref copy (- at 2)) to)
      copy)))

(deftest rfc4514-leading-hash
  ;; #35: a string value that looks like a hex dump is still a string: its
  ;; leading # is escaped. A value of another type prints as #<hex of its DER>.
  (with-fake
    (let* ((key (crypto-protocol:load-private-key (fixture "pyca/ca-key.pem")))
           (cert (crypto-protocol:make-self-signed-certificate
                  key :subject '(("CN" . "#04024869")) :serial-number 1 :days 1))
           ;; same certificate, the CN's UTF8String (12) retagged as OCTET STRING (4)
           (odd (crypto-protocol:load-certificate
                 (%retag-first (crypto-protocol:certificate-der cert) 12 4))))
      (ok (equal "CN=\\#04024869" (crypto-protocol:certificate-subject-string cert)))
      (ok (equalp "CN=#0409233034303234383639" (crypto-protocol:certificate-issuer-string odd))
          "the issuer comes first in the DER: that one is retagged")
      (ok (equal '(("CN" . "#04024869")) (crypto-protocol:certificate-subject cert))))))

(deftest build-csr
  (with-fake
    (let* ((key (crypto-protocol:load-private-key (fixture "pyca/ec-key.pem")))
           (csr (crypto-protocol:make-csr key :subject '(("CN" . "req.test"))
                                              :subject-alt-names '((:dns "req.test")))))
      (ok (equal "CN=req.test" (crypto-protocol:csr-subject-string csr)))
      (ok (equal '((:dns "req.test")) (crypto-protocol:csr-subject-alt-names csr)))
      (ok (eq :ecdsa-with-sha256 (crypto-protocol:csr-signature-algorithm csr)))
      (ok (crypto-protocol:verify-csr-signature csr))
      (let ((again (crypto-protocol:load-csr (crypto-protocol:encode-csr csr))))
        (ok (equalp (crypto-protocol:csr-der csr) (crypto-protocol:csr-der again))))
      (multiple-value-bind (ca) (%ca-and-leaf)
        (let ((cert (crypto-protocol:make-certificate
                     :request csr :issuer ca
                     :signing-key (crypto-protocol:load-private-key (fixture "pyca/ca-key.pem")))))
          (ok (equal "CN=req.test" (crypto-protocol:certificate-subject-string cert)))
          (ok (equal '((:dns "req.test")) (crypto-protocol:certificate-subject-alt-names cert)))
          (ok (crypto-protocol:verify-certificate-signature cert ca)))))))

(deftest build-pkcs12
  (with-fake
    (multiple-value-bind (ca leaf ca-key leaf-key) (%ca-and-leaf)
      (declare (ignore ca-key))
      (let ((p12 (crypto-protocol:encode-pkcs12 :private-key leaf-key :certificate leaf
                                                :ca-certificates (list ca)
                                                :password "pw" :name "leaf")))
        (multiple-value-bind (k c extra) (crypto-protocol:load-pkcs12 p12 :password "pw")
          (ok (equalp (crypto-protocol:key-der leaf-key) (crypto-protocol:key-der k)))
          (ok (equalp (crypto-protocol:certificate-der leaf) (crypto-protocol:certificate-der c)))
          (ok (equalp (list (crypto-protocol:certificate-der ca))
                     (mapcar #'crypto-protocol:certificate-der extra))))
        (ok (signals (crypto-protocol:load-pkcs12 (subseq p12 0 100) :password "pw")
                     (quote crypto-protocol:crypto-format-error))))
      (let ((plain (crypto-protocol:encode-pkcs12 :private-key leaf-key :certificate leaf)))
        (multiple-value-bind (k c extra) (crypto-protocol:load-pkcs12 plain)
          (ok (equalp (crypto-protocol:key-der leaf-key) (crypto-protocol:key-der k)))
          (ok (equalp (crypto-protocol:certificate-der leaf) (crypto-protocol:certificate-der c)))
          (ok (null extra))))
      (multiple-value-bind (k c extra)
          (crypto-protocol:load-pkcs12 (crypto-protocol:encode-pkcs12 :ca-certificates (list ca)))
        (ok (null k)) (ok (null c)) (ok (= 1 (length extra)))))))

(deftest ecdsa-curve-and-hash-may-differ
  "A P-384 CA may sign with SHA-256: the scheme is :ecdsa-p384-sha256."
  (with-fake
    (multiple-value-bind (ca leaf ca-key) (%ca-and-leaf)
      (declare (ignore leaf))
      (let ((cert (crypto-protocol:make-certificate
                   :subject '(("CN" . "mixed.test")) :issuer ca :hash :sha256
                   :public-key (crypto-protocol:private-key-public-key ca-key)
                   :signing-key ca-key)))
        (ok (eq :ecdsa-with-sha256 (crypto-protocol:certificate-signature-algorithm cert)))
        (ok (crypto-protocol:verify-certificate-signature cert ca))
        (ok (eq :ecdsa-p384-sha256
                (crypto-protocol::%signature-scheme
                 (list :algorithm (crypto-protocol:certificate-signature-algorithm-oid cert))
                 (crypto-protocol:private-key-public-key ca-key))))))))
