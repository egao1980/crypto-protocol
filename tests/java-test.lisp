(in-package #:crypto-protocol/tests)

;;; Java (JDK + Bouncy Castle) is the main reference; PyCA is the second.
;;; tests/java/run.sh made tests/fixtures/java/ and read it into java-gold.sexp;
;;; it also read the Lisp-made files in tests/fixtures/lisp-made/. Here the
;;; protocol's pure-Lisp parse must agree with what the JDK saw. Checks that
;;; need real math (MACs, PBKDF2, signatures) run in the backend repos.

(defun read-gold (file)
  (with-open-file (in (fixture file) :external-format :utf-8)
    (with-standard-io-syntax
      (let ((*read-eval* nil)
            (*package* (find-package :crypto-protocol/tests)))
        (read in)))))

(defun hexint (string) (parse-integer string :radix 16))

(defun %ip= (a b)
  (= (ip-protocol:ip-integer (ip-protocol:parse-ip a)) (ip-protocol:ip-integer (ip-protocol:parse-ip b))))

(defun %san= (java lisp)
  (and (= (length java) (length lisp))
       (every (lambda (j l)
                (and (eq (first j) (first l))
                     (if (eq (first j) :ip)
                         (%ip= (second j) (second l))
                         (equal (second j) (second l)))))
              java lisp)))

(defun check-certificate-against (g c)
  "Compare certificate C with the JDK's view G (a gold plist)."
  (ok (= (getf g :version) (crypto-protocol:certificate-version c)))
  (ok (= (getf g :serial-number) (crypto-protocol:certificate-serial-number c)))
  (ok (equal (getf g :subject-string) (crypto-protocol:certificate-subject-string c)) "subject")
  (ok (equal (getf g :issuer-string) (crypto-protocol:certificate-issuer-string c)) "issuer")
  (ok (= (getf g :not-before) (crypto-protocol:certificate-not-before c)))
  (ok (= (getf g :not-after) (crypto-protocol:certificate-not-after c)))
  (ok (%san= (getf g :subject-alt-names) (crypto-protocol:certificate-subject-alt-names c)) "SANs")
  (ok (equal (getf g :key-usage) (crypto-protocol:certificate-key-usage c)) "key usage")
  (ok (equal (getf g :extended-key-usage) (crypto-protocol:certificate-extended-key-usage c)) "EKU")
  (ok (eq (getf g :ca) (crypto-protocol:certificate-ca-p c)))
  (ok (eql (getf g :path-length) (crypto-protocol:certificate-path-length c)))
  (ok (equal (getf g :signature-algorithm-oid) (crypto-protocol:certificate-signature-algorithm-oid c)))
  (let ((pub (crypto-protocol:certificate-public-key c)))
    (ok (eq (getf g :public-key-algorithm) (crypto-protocol:key-algorithm pub)) "key algorithm")
    (when (getf g :public-key-size)
      (ok (eql (getf g :public-key-size) (crypto-protocol:key-size pub))))
    (ok (eq (getf g :public-key-curve) (crypto-protocol:key-curve pub)))
    (ok (equal (getf g :spki-der) (hex (crypto-protocol:key-der pub))) "SPKI DER")))

(defun check-key-against (g key)
  "Compare private KEY's components with the JDK's view G."
  (ok (eq (getf g :algorithm) (crypto-protocol:key-algorithm key)) "key algorithm")
  (let ((c (unless (crypto-protocol:pq-signature-algorithm-p (getf g :algorithm))
             (crypto-protocol:key-components key))))
    (case (getf g :algorithm)
      (:rsa (ok (= (getf g :size) (crypto-protocol:key-size key)))
            (ok (= (hexint (getf g :n)) (getf c :n)) "n")
            (ok (= (getf g :e) (getf c :e)) "e")
            (ok (= (hexint (getf g :d)) (getf c :d)) "d")
            (ok (= (hexint (getf g :p)) (getf c :p)) "p")
            (ok (= (hexint (getf g :q)) (getf c :q)) "q"))
      (:ec (ok (eq (getf g :curve) (getf c :curve)))
           (ok (= (hexint (getf g :d)) (getf c :d)) "d")
           (when (getf c :point)
             (ok (equal (getf g :point) (hex (getf c :point))) "public point")))
      ((:ed25519 :ed448) (ok (equal (getf g :seed) (hex (getf c :seed))) "seed")))))

(defun check-csr-against (g csr)
  (ok (equal (getf g :subject-string) (crypto-protocol:csr-subject-string csr)))
  (ok (%san= (getf g :subject-alt-names) (crypto-protocol:csr-subject-alt-names csr)))
  (ok (equal (getf g :signature-algorithm-oid) (crypto-protocol:csr-signature-algorithm-oid csr)))
  (ok (equal (getf g :spki-der) (hex (crypto-protocol:key-der (crypto-protocol:csr-public-key csr))))))

(defun check-against-java (dir gold-file)
  (with-fake
    (dolist (g (read-gold gold-file))
      (let ((path (fixture (format nil "~a/~a" dir (getf g :file)))))
        (testing (getf g :file)
          (ok (null (getf g :error)) "the JDK read it")
          (ecase (getf g :kind)
            (:certificate (check-certificate-against g (crypto-protocol:load-certificate path)))
            (:private-key (check-key-against g (crypto-protocol:load-private-key path)))
            (:csr (check-csr-against g (crypto-protocol:load-csr path)))
            ;; need PBKDF2 / the PKCS#12 MAC: crypto-backend-* test these
            ((:encrypted-private-key :pkcs12)
             (ok (signals (crypto-protocol:load-private-key (read-octets path))
                          'crypto-protocol:crypto-error)))
            ((nil) nil)))))))

(deftest java-made-files-parse-like-the-jdk
  (check-against-java "java" "java/java-gold.sexp"))

;;; Lisp-made files (fake signatures; deterministic) read by the JDK

(defun lisp-made-files ()
  (with-fake
    (multiple-value-bind (ca leaf ca-key leaf-key) (%ca-and-leaf)
      (declare (ignore ca-key))
      (list (cons "lisp-ca-cert.der" (crypto-protocol:certificate-der ca))
            (cons "lisp-leaf-cert.der" (crypto-protocol:certificate-der leaf))
            (cons "lisp-csr.der"
                  (crypto-protocol:csr-der
                   (crypto-protocol:make-csr leaf-key
                                             :subject '(("O" . "Lisp") ("CN" . "csr.lisp.test"))
                                             :subject-alt-names '((:dns "csr.lisp.test")
                                                                  (:ip "10.9.8.7")))))
            (cons "lisp-leaf-key.der" (crypto-protocol:key-der leaf-key))
            (cons "lisp-rsa-key.der" (crypto-protocol:key-der
                                      (crypto-protocol:load-private-key
                                       (fixture "pyca/rsa-key-traditional.pem"))))))))

(defun write-lisp-made (&optional (dir (fixture "lisp-made/")))
  "Refresh tests/fixtures/lisp-made/ (then run tests/java/run.sh read on it)."
  (ensure-directories-exist dir)
  (loop for (name . octets) in (lisp-made-files)
        do (with-open-file (out (merge-pathnames name dir) :direction :output
                                :element-type '(unsigned-byte 8) :if-exists :supersede)
             (write-sequence octets out))))

(deftest lisp-made-files-are-current
  (loop for (name . octets) in (lisp-made-files)
        do (ok (equalp octets (read-octets (fixture (concatenate 'string "lisp-made/" name))))
               name)))

(deftest lisp-made-files-parse-like-the-jdk
  (check-against-java "lisp-made" "lisp-made/java-gold.sexp"))
