(in-package #:crypto-protocol/tests)

;;; Built-in SHA-256 / HMAC-SHA256 (no backend). References:
;;;   NIST CAVP SHA256ShortMsg / LongMsg / Monte and HMAC [L=32] (fixtures/nist/)
;;;   JCA + Bouncy Castle gold on random inputs (fixtures/sha256/gold.sexp,
;;;   made by tests/java/run.sh digest; Python hashlib agrees, check-python.py)

(defun unhex (string)
  (let* ((s (string-trim '(#\Space #\Return #\Newline) string))
         (out (make-array (floor (length s) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length out) out)
      (setf (aref out i) (parse-integer s :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun read-rsp (name)
  "Records of a CAVP .rsp file: a list of alists (\"Len\" . \"8\") ..., in order."
  (with-open-file (in (fixture (concatenate 'string "nist/" name)))
    (let ((records '()) (current '()))
      (loop for raw = (read-line in nil)
            while raw
            do (let* ((line (string-trim '(#\Space #\Return #\Tab) raw))
                      (eq (position #\= line)))
                 (cond ((or (zerop (length line)) (char= (char line 0) #\#)
                            (char= (char line 0) #\[))
                        (when current (push (nreverse current) records) (setf current '())))
                       (eq (push (cons (string-trim " " (subseq line 0 eq))
                                       (string-trim " " (subseq line (1+ eq))))
                                 current)))))
      (when current (push (nreverse current) records))
      (nreverse records))))

(defun field (record name) (cdr (assoc name record :test #'string=)))

(defun builtin-sha256 (octets)
  (crypto-protocol:digest octets :algorithm :sha256 :backend nil))

(defparameter +chunk-sizes+ (quote (0 1 7 63 64 65 3 128 150 31 55 56 2 200)))

(defun chunked-sha256 (octets skew &key (ctx (crypto-protocol:make-hasher nil :sha256)))
  "Feed OCTETS through the incremental API in pieces of +CHUNK-SIZES+,
starting SKEW steps into the cycle."
  (let ((i 0) (n (length octets)) (step skew))
    (loop while (< i n)
          do (let ((k (min (- n i) (nth (mod (incf step) (length +chunk-sizes+)) +chunk-sizes+))))
               (crypto-protocol:update! ctx octets :start i :end (+ i k))
               (incf i k)))
    (crypto-protocol:finalize ctx)))

(defun %msg-records (name)
  (remove-if-not (lambda (r) (field r "MD")) (read-rsp name)))

(defun %msg (r)
  (let ((len (parse-integer (field r "Len"))))
    (subseq (unhex (field r "Msg")) 0 (floor len 8))))

(deftest nist-sha256-short-msg
  (let ((records (%msg-records "SHA256ShortMsg.rsp"))
        (bad 0))
    (ok (= 65 (length records)) "65 short messages")
    (dolist (r records)
      (unless (equalp (unhex (field r "MD")) (builtin-sha256 (%msg r)))
        (incf bad)))
    (ok (zerop bad) (format nil "~d short-message mismatches" bad))))

(deftest nist-sha256-long-msg
  (let ((records (%msg-records "SHA256LongMsg.rsp"))
        (rng 0)
        (bad 0))
    (ok (= 64 (length records)) "64 long messages")
    (dolist (r records)
      (let ((m (%msg r)) (md (unhex (field r "MD"))))
        (unless (and (equalp md (builtin-sha256 m))
                     (equalp md (chunked-sha256 m rng)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d long-message mismatches" bad))))

(deftest nist-sha256-monte-carlo
  "FIPS 180-4 SHAVS Monte Carlo: 100 checkpoints of 1000 chained hashes."
  (let* ((records (read-rsp "SHA256Monte.rsp"))
         (seed (unhex (field (find-if (lambda (r) (field r "Seed")) records) "Seed")))
         (checks (mapcar (lambda (r) (unhex (field r "MD")))
                         (remove-if-not (lambda (r) (field r "MD")) records)))
         (bad 0))
    (ok (= 100 (length checks)) "100 checkpoints")
    (dolist (expected checks)
      (let ((md0 seed) (md1 seed) (md2 seed))
        (dotimes (i 1000)
          (let ((m (concatenate '(simple-array (unsigned-byte 8) (*)) md0 md1 md2)))
            (setf md0 md1 md1 md2 md2 (builtin-sha256 m))))
        (unless (equalp expected md2) (incf bad))
        (setf seed md2)))
    (ok (zerop bad) (format nil "~d Monte Carlo checkpoint mismatches" bad))))

(deftest nist-hmac-sha256
  (let ((records (remove-if-not (lambda (r) (field r "Mac")) (read-rsp "HMAC-SHA256.rsp")))
        (bad 0))
    (ok (= 225 (length records)) "225 HMAC-SHA256 cases")
    (dolist (r records)
      (let* ((key (unhex (field r "Key")))
             (msg (unhex (field r "Msg")))
             (mac (unhex (field r "Mac")))
             (got (crypto-protocol:hmac key msg :algorithm :sha256 :backend nil))
             (ctx (crypto-protocol:make-mac-ctx nil :sha256 key)))
        (crypto-protocol:update! ctx msg :end 7)
        (crypto-protocol:update! ctx msg :start 7)
        (unless (and (equalp mac (subseq got 0 (length mac)))
                     (equalp got (crypto-protocol:finalize ctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d HMAC mismatches" bad))))

(deftest java-bc-sha256-gold
  "Random inputs, JCA + Bouncy Castle gold: one-shot, chunked, offsets, HMAC."
  (let ((cases (read-gold "sha256/gold.sexp"))
        (rng 3)
        (bad 0))
    (ok (= 80 (length cases)) "80 gold cases")
    (dolist (g cases)
      (let* ((key (unhex (getf g :key)))
             (msg (unhex (getf g :msg)))
             (sha (unhex (getf g :sha256)))
             (mac (unhex (getf g :hmac-sha256)))
             ;; the message inside a bigger, non-simple vector
             (wide (make-array (+ 5 (length msg) 3) :element-type '(unsigned-byte 8)
                                                    :initial-element 9 :adjustable t))
             (mctx (crypto-protocol:make-mac-ctx nil :sha256 key)))
        (replace wide msg :start1 5)
        (unless (and (equalp sha (builtin-sha256 msg))
                     (equalp sha (chunked-sha256 msg rng))
                     (equalp sha (crypto-protocol:digest wide :backend nil
                                                              :start 5 :end (+ 5 (length msg))))
                     (equalp sha (chunked-sha256 (coerce msg 'simple-vector) rng))
                     (equalp mac (crypto-protocol:hmac key msg :backend nil))
                     (equalp mac (chunked-sha256 msg rng :ctx mctx)))
          (incf bad))))
    (ok (zerop bad) (format nil "~d gold mismatches" bad))))

(deftest builtin-when-no-backend
  (let ((crypto-protocol:*crypto-backend* nil)
        (abc (map '(vector (unsigned-byte 8)) #'char-code "abc")))
    (ok (string= "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                 (hex (crypto-protocol:digest abc))))
    (ok (string= "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                 (hex (crypto-protocol:finalize
                       (crypto-protocol:update! (crypto-protocol:make-hasher nil :sha256) abc)))))
    ;; RFC 4231 test case 2
    (ok (string= "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
                 (hex (crypto-protocol:hmac (map '(vector (unsigned-byte 8)) #'char-code "Jefe")
                                            (map '(vector (unsigned-byte 8)) #'char-code
                                                 "what do ya want for nothing?")))))
    (ok (signals (crypto-protocol:digest abc :algorithm :sha384) 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:hmac abc abc :algorithm :sha384) 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:make-hasher nil :sha384) 'crypto-protocol:crypto-error))
    (ok (signals (crypto-protocol:digest abc :start 2 :end 9) 'crypto-protocol:crypto-error))
    (let ((h (crypto-protocol:make-hasher nil :sha256)))
      (ok (signals (crypto-protocol:update! h "abc") 'crypto-protocol:crypto-key-error))
      (crypto-protocol:finalize h)
      (ok (signals (crypto-protocol:update! h abc) 'crypto-protocol:crypto-error)
          "no update after finalize")
      (ok (signals (crypto-protocol:finalize h) 'crypto-protocol:crypto-error)
          "no second finalize"))))

(deftest backend-takes-over
  "A set backend wins over the built-in one; NIL picks the built-in one."
  (let* ((abc (map '(vector (unsigned-byte 8)) #'char-code "abc"))
         (builtin (crypto-protocol:digest abc :backend nil))
         (crypto-protocol:*crypto-backend* (make-instance 'fake-backend)))
    (ok (equalp (fake-hash abc 32) (crypto-protocol:digest abc)))
    (ok (not (equalp builtin (crypto-protocol:digest abc))))
    (ok (equalp builtin (crypto-protocol:digest abc :backend nil)))
    (ok (every #'zerop (crypto-protocol:hmac abc abc)) "fake HMAC is all zeros")))
