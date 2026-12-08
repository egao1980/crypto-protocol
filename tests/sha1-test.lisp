(in-package #:crypto-protocol/tests)

;;; Built-in SHA-1 / HMAC-SHA1 (no backend). References:
;;;   NIST CAVP SHA1ShortMsg / LongMsg / Monte and HMAC [L=20] (fixtures/nist/)
;;;   FIPS 180 one million 'a' (JCA MessageDigest and hashlib agree)
;;;   JCA + Bouncy Castle gold on random inputs (fixtures/sha1/gold.sexp,
;;;   made by tests/java/run.sh digest INPUTS sha1; hashlib and PyCA agree,
;;;   check-python.py). Helpers come from sha256-test.lisp.

(defun builtin-sha1 (octets)
  (crypto-protocol:digest octets :algorithm :sha1 :backend nil))

(defun chunked-sha1 (octets skew &key (ctx (crypto-protocol:make-hasher nil :sha1)))
  (chunked-sha256 octets skew :ctx ctx))

(defun ascii (string) (map '(vector (unsigned-byte 8)) #'char-code string))

(deftest nist-sha1-short-msg
  (let ((records (%msg-records "SHA1ShortMsg.rsp"))
        (bad 0))
    (ok (= 65 (length records)) "65 short messages")
    (dolist (r records)
      (unless (equalp (unhex (field r "MD")) (builtin-sha1 (%msg r)))
        (incf bad)))
    (ok (zerop bad) (format nil "~d short-message mismatches" bad))))

(deftest nist-sha1-long-msg
  (let ((records (%msg-records "SHA1LongMsg.rsp"))
        (rng 0)
        (bad 0))
    (ok (= 64 (length records)) "64 long messages")
    (dolist (r records)
      (let ((m (%msg r)) (md (unhex (field r "MD"))))
        (unless (and (equalp md (builtin-sha1 m))
                     (equalp md (chunked-sha1 m (incf rng))))
          (incf bad))))
    (ok (zerop bad) (format nil "~d long-message mismatches" bad))))

(deftest nist-sha1-monte-carlo
  "FIPS 180-4 SHAVS Monte Carlo: 100 checkpoints of 1000 chained hashes."
  (let* ((records (read-rsp "SHA1Monte.rsp"))
         (seed (unhex (field (find-if (lambda (r) (field r "Seed")) records) "Seed")))
         (checks (mapcar (lambda (r) (unhex (field r "MD")))
                         (remove-if-not (lambda (r) (field r "MD")) records)))
         (bad 0))
    (ok (= 100 (length checks)) "100 checkpoints")
    (dolist (expected checks)
      (let ((md0 seed) (md1 seed) (md2 seed))
        (dotimes (i 1000)
          (let ((m (concatenate '(simple-array (unsigned-byte 8) (*)) md0 md1 md2)))
            (setf md0 md1 md1 md2 md2 (builtin-sha1 m))))
        (unless (equalp expected md2) (incf bad))
        (setf seed md2)))
    (ok (zerop bad) (format nil "~d Monte Carlo checkpoint mismatches" bad))))

(deftest sha1-million-a
  (let ((m (make-array 1000000 :element-type '(unsigned-byte 8) :initial-element 97)))
    (ok (string= "34aa973cd4c4daa4f61eeb2bdbad27316534016f" (hex (builtin-sha1 m))))
    (ok (string= "34aa973cd4c4daa4f61eeb2bdbad27316534016f" (hex (chunked-sha1 m 3)))
        "incremental")))

(deftest nist-hmac-sha1
  (let ((records (remove-if-not (lambda (r) (field r "Mac")) (read-rsp "HMAC-SHA1.rsp")))
        (bad 0))
    (ok (= 300 (length records)) "300 HMAC-SHA1 cases")
    (dolist (r records)
      (let* ((key (unhex (field r "Key")))
             (msg (unhex (field r "Msg")))
             (mac (unhex (field r "Mac")))
             (got (crypto-protocol:hmac key msg :algorithm :sha1 :backend nil))
             (ctx (crypto-protocol:make-mac-ctx nil :sha1 key)))
        (crypto-protocol:update! ctx msg :end 7)
        (crypto-protocol:update! ctx msg :start 7)
        (unless (and (= 20 (length got))
                     (equalp mac (subseq got 0 (length mac)))
                     (equalp got (crypto-protocol:finalize ctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d HMAC mismatches" bad))))

(deftest java-bc-sha1-gold
  "Random inputs, JCA + Bouncy Castle gold: one-shot, chunked, offsets, HMAC."
  (let ((cases (read-gold "sha1/gold.sexp"))
        (rng 1)
        (bad 0))
    (ok (= 80 (length cases)) "80 gold cases")
    (dolist (g cases)
      (let* ((key (unhex (getf g :key)))
             (msg (unhex (getf g :msg)))
             (sha (unhex (getf g :sha1)))
             (mac (unhex (getf g :hmac-sha1)))
             (wide (make-array (+ 5 (length msg) 3) :element-type '(unsigned-byte 8)
                                                    :initial-element 9 :adjustable t))
             (mctx (crypto-protocol:make-mac-ctx nil :sha1 key)))
        (replace wide msg :start1 5)
        (unless (and (equalp sha (builtin-sha1 msg))
                     (equalp sha (chunked-sha1 msg (incf rng)))
                     (equalp sha (crypto-protocol:digest wide :algorithm :sha1 :backend nil
                                                              :start 5 :end (+ 5 (length msg))))
                     (equalp sha (chunked-sha1 (coerce msg 'simple-vector) rng))
                     (equalp mac (crypto-protocol:hmac key msg :algorithm :sha1 :backend nil))
                     (equalp mac (chunked-sha1 msg rng :ctx mctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d gold mismatches" bad))))

(deftest sha1-builtin-when-no-backend
  (let ((crypto-protocol:*crypto-backend* nil)
        (abc (ascii "abc")))
    (ok (string= "a9993e364706816aba3e25717850c26c9cd0d89d"
                 (hex (crypto-protocol:digest abc :algorithm :sha1))))
    ;; RFC 2202 test case 2
    (ok (string= "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
                 (hex (crypto-protocol:hmac (ascii "Jefe") (ascii "what do ya want for nothing?")
                                            :algorithm :sha1))))
    ;; RFC 6238 appendix B, SHA-1, T = 59 s: HMAC over the 8-octet counter 1
    (ok (string= "75a48a19d4cbe100644e8ac1397eea747a2d33ab"
                 (hex (crypto-protocol:hmac (ascii "12345678901234567890")
                                            (make-array 8 :element-type '(unsigned-byte 8)
                                                          :initial-contents '(0 0 0 0 0 0 0 1))
                                            :algorithm :sha1))))
    (let ((h (crypto-protocol:make-hasher nil :sha1)))
      (ok (signals (crypto-protocol:update! h "abc") 'crypto-protocol:crypto-key-error))
      (ok (signals (crypto-protocol:update! h abc :start 2 :end 9) 'crypto-protocol:crypto-error))
      (crypto-protocol:finalize h)
      (ok (signals (crypto-protocol:update! h abc) 'crypto-protocol:crypto-error)
          "no update after finalize")
      (ok (signals (crypto-protocol:finalize h) 'crypto-protocol:crypto-error)
          "no second finalize"))
    (let ((m (crypto-protocol:make-mac-ctx nil :sha1 abc)))
      (crypto-protocol:finalize m)
      (ok (signals (crypto-protocol:finalize m) 'crypto-protocol:crypto-error)
          "no second HMAC finalize"))))

(deftest sha1-backend-takes-over
  (let* ((abc (ascii "abc"))
         (builtin (crypto-protocol:digest abc :algorithm :sha1 :backend nil))
         (crypto-protocol:*crypto-backend* (make-instance 'fake-backend)))
    (ok (equalp (fake-hash abc 20) (crypto-protocol:digest abc :algorithm :sha1)))
    (ok (equalp builtin (crypto-protocol:digest abc :algorithm :sha1 :backend nil)))))
