(in-package #:crypto-protocol/tests)

;;; Built-in SHA-512 / HMAC-SHA512 (no backend). References:
;;;   NIST CAVP SHA512ShortMsg / LongMsg / Monte and HMAC [L=64] (fixtures/nist/)
;;;   JCA + Bouncy Castle gold on random inputs (fixtures/sha512/gold.sexp,
;;;   made by tests/java/run.sh digest INPUTS sha512; Python hashlib agrees,
;;;   check-python.py). Helpers come from sha256-test.lisp.

(defun builtin-sha512 (octets)
  (crypto-protocol:digest octets :algorithm :sha512 :backend nil))

(defun chunked-sha512 (octets skew &key (ctx (crypto-protocol:make-hasher nil :sha512)))
  (chunked-sha256 octets skew :ctx ctx))

(deftest nist-sha512-short-msg
  (let ((records (%msg-records "SHA512ShortMsg.rsp"))
        (bad 0))
    (ok (= 129 (length records)) "129 short messages")
    (dolist (r records)
      (unless (equalp (unhex (field r "MD")) (builtin-sha512 (%msg r)))
        (incf bad)))
    (ok (zerop bad) (format nil "~d short-message mismatches" bad))))

(deftest nist-sha512-long-msg
  (let ((records (%msg-records "SHA512LongMsg.rsp"))
        (rng 0)
        (bad 0))
    (ok (= 128 (length records)) "128 long messages")
    (dolist (r records)
      (let ((m (%msg r)) (md (unhex (field r "MD"))))
        (unless (and (equalp md (builtin-sha512 m))
                     (equalp md (chunked-sha512 m (incf rng))))
          (incf bad))))
    (ok (zerop bad) (format nil "~d long-message mismatches" bad))))

(deftest nist-sha512-monte-carlo
  "FIPS 180-4 SHAVS Monte Carlo: 100 checkpoints of 1000 chained hashes."
  (let* ((records (read-rsp "SHA512Monte.rsp"))
         (seed (unhex (field (find-if (lambda (r) (field r "Seed")) records) "Seed")))
         (checks (mapcar (lambda (r) (unhex (field r "MD")))
                         (remove-if-not (lambda (r) (field r "MD")) records)))
         (bad 0))
    (ok (= 100 (length checks)) "100 checkpoints")
    (dolist (expected checks)
      (let ((md0 seed) (md1 seed) (md2 seed))
        (dotimes (i 1000)
          (let ((m (concatenate '(simple-array (unsigned-byte 8) (*)) md0 md1 md2)))
            (setf md0 md1 md1 md2 md2 (builtin-sha512 m))))
        (unless (equalp expected md2) (incf bad))
        (setf seed md2)))
    (ok (zerop bad) (format nil "~d Monte Carlo checkpoint mismatches" bad))))

(deftest nist-hmac-sha512
  (let ((records (remove-if-not (lambda (r) (field r "Mac")) (read-rsp "HMAC-SHA512.rsp")))
        (bad 0))
    (ok (= 375 (length records)) "375 HMAC-SHA512 cases")
    (dolist (r records)
      (let* ((key (unhex (field r "Key")))
             (msg (unhex (field r "Msg")))
             (mac (unhex (field r "Mac")))
             (got (crypto-protocol:hmac key msg :algorithm :sha512 :backend nil))
             (ctx (crypto-protocol:make-mac-ctx nil :sha512 key)))
        (crypto-protocol:update! ctx msg :end 7)
        (crypto-protocol:update! ctx msg :start 7)
        (unless (and (= 64 (length got))
                     (equalp mac (subseq got 0 (length mac)))
                     (equalp got (crypto-protocol:finalize ctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d HMAC mismatches" bad))))

(deftest java-bc-sha512-gold
  "Random inputs, JCA + Bouncy Castle gold: one-shot, chunked, offsets, HMAC."
  (let ((cases (read-gold "sha512/gold.sexp"))
        (rng 5)
        (bad 0))
    (ok (= 80 (length cases)) "80 gold cases")
    (dolist (g cases)
      (let* ((key (unhex (getf g :key)))
             (msg (unhex (getf g :msg)))
             (sha (unhex (getf g :sha512)))
             (mac (unhex (getf g :hmac-sha512)))
             (wide (make-array (+ 5 (length msg) 3) :element-type '(unsigned-byte 8)
                                                    :initial-element 9 :adjustable t))
             (mctx (crypto-protocol:make-mac-ctx nil :sha512 key)))
        (replace wide msg :start1 5)
        (unless (and (equalp sha (builtin-sha512 msg))
                     (equalp sha (chunked-sha512 msg (incf rng)))
                     (equalp sha (crypto-protocol:digest wide :algorithm :sha512 :backend nil
                                                              :start 5 :end (+ 5 (length msg))))
                     (equalp sha (chunked-sha512 (coerce msg 'simple-vector) rng))
                     (equalp mac (crypto-protocol:hmac key msg :algorithm :sha512 :backend nil))
                     (equalp mac (chunked-sha512 msg rng :ctx mctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d gold mismatches" bad))))

(deftest sha512-builtin-when-no-backend
  (let ((crypto-protocol:*crypto-backend* nil)
        (abc (map '(vector (unsigned-byte 8)) #'char-code "abc")))
    (ok (string= (concatenate 'string
                              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
                 (hex (crypto-protocol:digest abc :algorithm :sha512))))
    ;; RFC 4231 test case 2
    (ok (string= (concatenate 'string
                              "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                              "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
                 (hex (crypto-protocol:hmac (map '(vector (unsigned-byte 8)) #'char-code "Jefe")
                                            (map '(vector (unsigned-byte 8)) #'char-code
                                                 "what do ya want for nothing?")
                                            :algorithm :sha512))))
    (let ((h (crypto-protocol:make-hasher nil :sha512)))
      (ok (signals (crypto-protocol:update! h "abc") 'crypto-protocol:crypto-key-error))
      (ok (signals (crypto-protocol:update! h abc :start 2 :end 9) 'crypto-protocol:crypto-error))
      (crypto-protocol:finalize h)
      (ok (signals (crypto-protocol:update! h abc) 'crypto-protocol:crypto-error)
          "no update after finalize")
      (ok (signals (crypto-protocol:finalize h) 'crypto-protocol:crypto-error)
          "no second finalize"))
    (let ((m (crypto-protocol:make-mac-ctx nil :sha512 abc)))
      (crypto-protocol:finalize m)
      (ok (signals (crypto-protocol:finalize m) 'crypto-protocol:crypto-error)
          "no second HMAC finalize"))
    (ok (signals (crypto-protocol:digest abc :algorithm :sha384) 'crypto-protocol:crypto-error))))

(deftest sha512-backend-takes-over
  (let* ((abc (map '(vector (unsigned-byte 8)) #'char-code "abc"))
         (builtin (crypto-protocol:digest abc :algorithm :sha512 :backend nil))
         (crypto-protocol:*crypto-backend* (make-instance 'fake-backend)))
    (ok (equalp (fake-hash abc 64) (crypto-protocol:digest abc :algorithm :sha512)))
    (ok (equalp builtin (crypto-protocol:digest abc :algorithm :sha512 :backend nil)))))

(deftest sha512-both-compression-functions
  "The u64 and the 32-bit-halves compression functions agree (each Lisp
runs only one of them in DIGEST)."
  (let ((state (make-random-state nil))
        (bad 0))
    (dotimes (n 200)
      (let ((h (make-array 16 :element-type '(unsigned-byte 32)))
            (block (make-array 140 :element-type '(unsigned-byte 8)))
            (off (random 13 state)))
        (dotimes (i 16) (setf (aref h i) (random #x100000000 state)))
        (dotimes (i 140) (setf (aref block i) (random 256 state)))
        (let ((h64 (copy-seq h))
              (h32 (copy-seq h)))
          (crypto-protocol::%sha512-block64
           h64 (make-array 80 :element-type '(unsigned-byte 64)) block off)
          (crypto-protocol::%sha512-block32
           h32 (make-array 160 :element-type '(unsigned-byte 32)) block off)
          (unless (equalp h64 h32) (incf bad)))))
    (ok (zerop bad) (format nil "~d of 200 random blocks differ" bad))))
