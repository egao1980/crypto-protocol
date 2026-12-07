(in-package #:crypto-protocol/tests)

(deftest pem-round-trip
  (let* ((der (read-octets (fixture "pyca/rsa-cert.der")))
         (pem (crypto-protocol:encode-pem "CERTIFICATE" der)))
    (ok (string= pem (uiop:read-file-string (fixture "pyca/rsa-cert.pem")))
        "same text as OpenSSL / PyCA")
    (ok (equalp (list (cons "CERTIFICATE" der)) (crypto-protocol:decode-pem pem)))
    (ok (equal '("CERTIFICATE" "CERTIFICATE")
               (mapcar #'car (crypto-protocol:decode-pem (fixture "pyca/chain.pem")))))
    (ok (null (crypto-protocol:decode-pem "no blocks here")))
    (ok (string= (format nil "-----BEGIN X-----~%-----END X-----~%")
                 (crypto-protocol:encode-pem "X" #())))))

(deftest pem-errors
  (dolist (bad (list (format nil "-----BEGIN CERTIFICATE-----~%!!!!~%-----END CERTIFICATE-----~%")
                     (format nil "-----BEGIN CERTIFICATE-----~%MIIB~%")
                     (format nil "-----BEGIN A-----~%AAAA~%-----END B-----~%")))
    (ok (signals (crypto-protocol:decode-pem bad) 'crypto-protocol:crypto-format-error))
    (let ((c (handler-case (crypto-protocol:decode-pem bad)
               (crypto-protocol:crypto-format-error (c) c))))
      (ok (typep c 'crypto-protocol:crypto-format-error)))))

(deftest ecdsa-signature-forms
  (let* ((raw (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0)))
    (setf (aref raw 31) 5 (aref raw 32) #x80)
    (let ((der (crypto-protocol:ecdsa-raw-to-der raw)))
      (ok (equal "302602010502210080" (subseq (hex der) 0 18))
          "r minimal, s gets a leading zero")
      (ok (equalp raw (crypto-protocol:ecdsa-der-to-raw der 32))))
    (ok (signals (crypto-protocol:ecdsa-der-to-raw #(48 3 2 1 5) 32)
                 'crypto-protocol:crypto-format-error))
    (ok (signals (crypto-protocol:ecdsa-der-to-raw #(1 2 3) 32)
                 'crypto-protocol:crypto-format-error))))
