;;; For users that only hash: no asn1-protocol, no key files.
(defsystem "crypto-protocol/digest"
  :version "0.12.0"
  :description "The backend protocol, the conditions and the built-in digests and HMACs"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on (#+sbcl "sb-rotate-byte")
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "protocol")
               (:file "sha256")
               (:file "sha512")
               (:file "sha1")
               (:file "md5")))

(defsystem "crypto-protocol"
  :version "0.12.0"
  :description "CLOS crypto protocol for cl-stack (recipes, hazmat AEAD/digest/HMAC/sign, X.509, CSRs, key files and PKCS#12 in pure Lisp on asn1-protocol, PQ KEM and signatures)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("crypto-protocol/digest"
               (:version "asn1-protocol" "0.1.0") "encoding-protocol"
               (:version "ip-protocol" "0.1.1"))
  :serial t
  :pathname "src"
  :components ((:file "x509")
               (:file "defaults")
               (:file "math")
               (:file "der")
               (:file "pem")
               (:file "keys")
               (:file "certificates")
               (:file "rsa")
               (:file "pkcs12")
               (:file "pq")
               (:file "jwk"))
  :in-order-to ((test-op (test-op "crypto-protocol/tests"))))

(defsystem "crypto-protocol/tests"
  :depends-on ("crypto-protocol" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2") (:version "ip-protocol" "0.1.1"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "protocol-test")
               (:file "x509-test")
               (:file "defaults-test")
               (:file "fake-backend")
               (:file "sha256-test")
               (:file "sha512-test")
               (:file "sha1-test")
               (:file "md5-test")
               (:file "digest-system-test")
               (:file "pem-test")
               (:file "parse-test")
               (:file "build-test")
               (:file "fuzz-test")
               (:file "java-test")
               (:file "rsa-test")
               (:file "jwk-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
