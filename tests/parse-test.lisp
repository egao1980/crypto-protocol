(in-package #:crypto-protocol/tests)

;;; Parsing in pure Lisp against the PyCA gold files (no backend math).

(deftest certificates-match-pyca-gold
  (with-fake
    (dolist (g (getf *gold* :certificates))
      (let* ((file (getf g :file))
             (c (crypto-protocol:load-certificate (fixture (concatenate 'string "pyca/" file)))))
        (testing file
          (ok (= (getf g :version) (crypto-protocol:certificate-version c)))
          (ok (= (getf g :serial-number) (crypto-protocol:certificate-serial-number c)))
          (ok (equal (getf g :subject) (crypto-protocol:certificate-subject c)))
          (ok (equal (getf g :subject-string) (crypto-protocol:certificate-subject-string c)))
          (ok (equal (getf g :issuer) (crypto-protocol:certificate-issuer c)))
          (ok (equal (getf g :issuer-string) (crypto-protocol:certificate-issuer-string c)))
          (ok (= (getf g :not-before) (crypto-protocol:certificate-not-before c)))
          (ok (= (getf g :not-after) (crypto-protocol:certificate-not-after c)))
          (ok (equal (getf g :subject-alt-names)
                     (crypto-protocol:certificate-subject-alt-names c)))
          (ok (equal (getf g :key-usage) (crypto-protocol:certificate-key-usage c)))
          (ok (equal (getf g :extended-key-usage)
                     (crypto-protocol:certificate-extended-key-usage c)))
          (ok (eq (getf g :ca) (crypto-protocol:certificate-ca-p c)))
          (ok (eql (getf g :path-length) (crypto-protocol:certificate-path-length c)))
          (ok (equal (getf g :signature-algorithm-oid)
                     (crypto-protocol:certificate-signature-algorithm-oid c)))
          (let ((pub (crypto-protocol:certificate-public-key c)))
            (ok (eq (getf g :public-key-algorithm) (crypto-protocol:key-algorithm pub)))
            (ok (eql (getf g :public-key-size) (crypto-protocol:key-size pub)))
            (ok (eq (getf g :public-key-curve) (crypto-protocol:key-curve pub)))))))))

(deftest certificate-raw-fields
  (with-fake
    (let ((c (crypto-protocol:load-certificate (fixture "pyca/rsa-cert.der"))))
      (ok (eq :sha256-with-rsa-encryption (crypto-protocol:certificate-signature-algorithm c))
          "algorithm keyword from the asn1 OID registry")
      (ok (= 256 (length (crypto-protocol:certificate-signature c))))
      (ok (equalp (subseq (crypto-protocol:certificate-der c) 4
                          (+ 4 (length (crypto-protocol:certificate-tbs-der c))))
                  (crypto-protocol:certificate-tbs-der c))
          "TBS DER is the exact bytes inside the certificate")
      (let ((exts (crypto-protocol:certificate-extensions c)))
        (ok (= 4 (length exts)))
        (ok (equal '("2.5.29.19" t) (subseq (first exts) 0 2)) "basicConstraints, critical")
        (ok (equalp #(48 0) (third (first exts))))))))

(deftest mozilla-roots-parse
  (with-fake
    (let* ((der (read-octets (fixture "roots.der")))
           (nodes (asn1:decode-all der))
           (certs (mapcar (lambda (n)
                            (crypto-protocol:load-certificate (asn1:node-der n)))
                          nodes)))
      (ok (= 113 (length certs)))
      (ok (every #'crypto-protocol:certificate-ca-p certs) "every root is a CA")
      (ok (every #'crypto-protocol:certificate-self-issued-p certs))
      (ok (every (lambda (c) (stringp (crypto-protocol:certificate-subject-string c))) certs))
      (ok (every (lambda (c) (member (crypto-protocol:key-algorithm
                                      (crypto-protocol:certificate-public-key c))
                                     '(:rsa :ec)))
                 certs)))))

(deftest keys-match-pyca-gold
  (with-fake
    (dolist (g (getf *gold* :keys))
      (unless (getf g :password)
        (let* ((file (getf g :file))
               (key (crypto-protocol:load-private-key (fixture (concatenate 'string "pyca/" file)))))
          (testing file
            (ok (eq (getf g :algorithm) (crypto-protocol:key-algorithm key)))
            (ok (eql (getf g :size) (crypto-protocol:key-size key)))
            (ok (eq (getf g :curve) (crypto-protocol:key-curve key)))
            (ok (equal (getf g :pkcs8-der) (hex (crypto-protocol:key-der key))))
            (unless (eq :ed25519 (getf g :algorithm))
              (ok (equal (getf g :spki-der)
                         (hex (crypto-protocol:key-der
                               (crypto-protocol:private-key-public-key key))))))))))
    (let ((pub (crypto-protocol:load-public-key (fixture "pyca/rsa-pub.pem"))))
      (ok (eq :rsa (crypto-protocol:key-algorithm pub)))
      (ok (equal (getf (gold :keys "rsa-key.pem") :spki-der) (hex (crypto-protocol:key-der pub)))))))

(deftest key-files-round-trip
  (with-fake
    (let ((ec (crypto-protocol:load-private-key (fixture "pyca/ec-key.pem")))
          (rsa (crypto-protocol:load-private-key (fixture "pyca/rsa-key.pem"))))
      (ok (string= (uiop:read-file-string (fixture "pyca/ec-key.pem"))
                   (crypto-protocol:encode-private-key ec)))
      (ok (string= (uiop:read-file-string (fixture "pyca/rsa-key-traditional.pem"))
                   (crypto-protocol:encode-private-key rsa :format :traditional)))
      (ok (string= (uiop:read-file-string (fixture "pyca/rsa-pub.pem"))
                   (crypto-protocol:encode-public-key rsa)))
      (let ((trad (crypto-protocol:encode-private-key ec :format :traditional)))
        (ok (search "BEGIN EC PRIVATE KEY" trad))
        (ok (equalp (crypto-protocol:key-der ec)
                    (crypto-protocol:key-der (crypto-protocol:load-private-key trad)))))
      (let ((enc (crypto-protocol:encode-private-key ec :password "pw")))
        (ok (search "BEGIN ENCRYPTED PRIVATE KEY" enc))
        (ok (equalp (crypto-protocol:key-der ec)
                    (crypto-protocol:key-der (crypto-protocol:load-private-key enc :password "pw"))))
        (ok (signals (crypto-protocol:load-private-key enc) 'crypto-protocol:crypto-password-required))))
    (ok (signals (crypto-protocol:load-private-key (fixture "pyca/rsa-key-enc.pem"))
                 'crypto-protocol:crypto-password-required))
    (ok (signals (crypto-protocol:load-private-key "not a key") 'crypto-protocol:crypto-format-error))
    (ok (signals (crypto-protocol:load-certificate (fixture "pyca/rsa-key.pem"))
                 'crypto-protocol:crypto-format-error))))

(deftest key-components-round-trip
  (with-fake
    (let* ((rsa (crypto-protocol:load-private-key (fixture "pyca/rsa-key.pem")))
           (c (crypto-protocol:key-components rsa))
           (again (crypto-protocol:make-private-key :rsa :n (getf c :n) :e (getf c :e)
                                                    :d (getf c :d) :p (getf c :p) :q (getf c :q))))
      (ok (equalp (crypto-protocol:key-der rsa) (crypto-protocol:key-der again))
          "dp dq qinv recomputed to the same PKCS#8"))
    (let* ((ec (crypto-protocol:load-private-key (fixture "pyca/ec-key.pem")))
           (c (crypto-protocol:key-components ec)))
      (ok (eq :p-256 (getf c :curve)))
      (ok (= 65 (length (getf c :point))))
      (ok (equalp (crypto-protocol:key-der ec)
                  (crypto-protocol:key-der
                   (crypto-protocol:make-private-key :ec :curve :p-256 :d (getf c :d)
                                                     :point (getf c :point)))))
      (ok (equalp (crypto-protocol:key-der (crypto-protocol:private-key-public-key ec))
                  (crypto-protocol:key-der
                   (crypto-protocol:make-public-key :ec :curve :p-256 :point (getf c :point))))))
    (let* ((ed (crypto-protocol:load-private-key (fixture "pyca/ed25519-key.pem")))
           (c (crypto-protocol:key-components ed)))
      (ok (= 32 (length (getf c :seed))))
      (ok (equalp (crypto-protocol:key-der ed)
                  (crypto-protocol:key-der
                   (crypto-protocol:make-private-key :ed25519 :seed (getf c :seed))))))))

(deftest csr-from-pyca
  (with-fake
    (let ((csr (crypto-protocol:load-csr (fixture "csr.der"))))
      (ok (equal "CN=csr.example" (crypto-protocol:csr-subject-string csr)))
      (ok (equal '((:dns "csr.example")) (crypto-protocol:csr-subject-alt-names csr))))))

(deftest asn1-errors-become-format-errors
  (with-fake
    (let ((c (handler-case (crypto-protocol:load-certificate #(48 3 2 1))
               (crypto-protocol:crypto-format-error (c) c))))
      (ok (typep c 'crypto-protocol:crypto-format-error))
      (ok (typep (crypto-protocol:crypto-error-cause c) 'asn1:asn1-error) ":cause is the asn1 error"))))
