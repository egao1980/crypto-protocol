(in-package #:crypto-protocol)

;;; Built-in SHA-1 (FIPS 180-4) and HMAC-SHA1 (RFC 2104), pure Lisp.
;;; Same rules as sha256.lisp: used when no backend is set; a loaded
;;; backend takes over.
;;; SHA-1 is for interop only: cache keys (botocore's SSO token cache),
;;; git object ids, HMAC-SHA1 for TOTP (RFC 6238), legacy PKCS#12 MACs.
;;; It is not collision resistant (SHAttered, 2017): never use it for
;;; signatures, certificates or new integrity checks.

(defstruct (sha1-hasher (:constructor %make-sha1-hasher ()) (:copier nil))
  "Built-in incremental SHA-1 (MAKE-HASHER with no backend). Feed it with
UPDATE!, finish with FINALIZE (20 octets, once). Interop only (cache keys,
git ids, TOTP): not for signatures."
  (h (make-array 5 :element-type '(unsigned-byte 32)
                   :initial-contents '(#x67452301 #xefcdab89 #x98badcfe #x10325476 #xc3d2e1f0))
     :type (simple-array (unsigned-byte 32) (5)))
  (buf (make-array 64 :element-type '(unsigned-byte 8))
       :type (simple-array (unsigned-byte 8) (64)))
  (fill 0 :type (integer 0 64))
  (count 0 :type unsigned-byte)
  (w (make-array 80 :element-type '(unsigned-byte 32))
     :type (simple-array (unsigned-byte 32) (80)))
  (done nil :type boolean))

(defun %sha1-block (h w block offset)
  "Compress the 64 octets of BLOCK starting at OFFSET into H."
  (declare (type (simple-array (unsigned-byte 32) (5)) h)
           (type (simple-array (unsigned-byte 32) (80)) w)
           (type %octet-buffer block)
           (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (optimize speed (safety 0)))
  (macrolet ((rotl (x n)
               #+sbcl `(the %u32 (sb-rotate-byte:rotate-byte ,n (byte 32 0) (the %u32 ,x)))
               ;; masked before the shift: every value fits 32 bits, so a fixnum
               #-sbcl
               `(the %u32 (logior (the %u32 (ash (the %u32 (logand (the %u32 ,x)
                                                                   ,(1- (ash 1 (- 32 n)))))
                                                 ,n))
                                  (the %u32 (ash (the %u32 ,x) ,(- n 32))))))
             ;; one mask for the whole sum: at most 5 terms, < 2^35
             (u32+ (&rest xs)
               `(the %u32 (logand #xffffffff
                                  ,(reduce (lambda (a b) `(%u32-op (+ ,a (the %u32 ,b))))
                                           (cons `(the %u32 ,(first xs)) (rest xs))))))
             (rounds (from below k f)
               `(loop for i of-type (integer 0 80) from ,from below ,below
                      do (let ((tt (u32+ (rotl a 5) ,f e ,k (aref w i))))
                           (declare (type %u32 tt))
                           (setf e d d c c (rotl b 30) b a a tt)))))
    (dotimes (i 16)
      (let ((j (+ offset (* 4 i))))
        (declare (type fixnum j))
        (setf (aref w i)
              (the %u32 (logior (the %u32 (logior (the %u32 (ash (aref block j) 24))
                                                  (the %u32 (ash (aref block (+ j 1)) 16))))
                                (the %u32 (logior (the %u32 (ash (aref block (+ j 2)) 8))
                                                  (aref block (+ j 3)))))))))
    (loop for i of-type (integer 16 80) from 16 below 80
          do (setf (aref w i)
                   (rotl (the %u32 (logxor (the %u32 (logxor (aref w (- i 3)) (aref w (- i 8))))
                                           (the %u32 (logxor (aref w (- i 14)) (aref w (- i 16))))))
                         1)))
    (let ((a (aref h 0)) (b (aref h 1)) (c (aref h 2)) (d (aref h 3)) (e (aref h 4)))
      (declare (type %u32 a b c d e))
      ;; Ch, Parity, Maj, Parity (FIPS 180-4, 4.1.1)
      (rounds 0 20 #x5a827999 (the %u32 (logxor d (the %u32 (logand b (the %u32 (logxor c d)))))))
      (rounds 20 40 #x6ed9eba1 (the %u32 (logxor (the %u32 (logxor b c)) d)))
      (rounds 40 60 #x8f1bbcdc (the %u32 (logior (the %u32 (logand b c))
                                                 (the %u32 (logand d (the %u32 (logior b c)))))))
      (rounds 60 80 #xca62c1d6 (the %u32 (logxor (the %u32 (logxor b c)) d)))
      (setf (aref h 0) (u32+ (aref h 0) a)
            (aref h 1) (u32+ (aref h 1) b)
            (aref h 2) (u32+ (aref h 2) c)
            (aref h 3) (u32+ (aref h 3) d)
            (aref h 4) (u32+ (aref h 4) e))))
  h)

(defun %sha1-update (state octets start end)
  "Feed OCTETS[START, END) into STATE. Only a simple octet vector is read in
place; any other octet vector is copied first."
  (when (stringp octets)
    (error 'crypto-key-error
           :message "expected octets; encode strings before calling crypto APIs"))
  (when (sha1-hasher-done state)
    (error 'crypto-error :message "SHA-1 hasher already finalized"))
  (let ((end (%check-range octets start end)))
    (unless (typep octets '%octet-buffer)
      (setf octets (coerce (subseq octets start end) '%octet-buffer)
            end (- end start)
            start 0))
    (let ((buf (sha1-hasher-buf state))
          (h (sha1-hasher-h state))
          (w (sha1-hasher-w state))
          (fill (sha1-hasher-fill state))
          (i start))
      (declare (type %octet-buffer octets)
               (type (integer 0 64) fill)
               (type (integer 0) i end))
      (when (plusp fill)
        (let ((n (min (- 64 fill) (- end i))))
          (replace buf octets :start1 fill :start2 i :end2 (+ i n))
          (incf fill n)
          (incf i n)
          (when (= fill 64)
            (%sha1-block h w buf 0)
            (setf fill 0))))
      (when (zerop fill)
        (loop while (<= (+ i 64) end)
              do (%sha1-block h w octets i)
                 (incf i 64))
        (replace buf octets :start1 0 :start2 i :end2 end)
        (setf fill (- end i)))
      (setf (sha1-hasher-fill state) fill)
      (incf (sha1-hasher-count state) (- end start))
      state)))

(defun %sha1-final (state)
  "Pad and finish STATE; return the 20-octet digest."
  (let* ((bits (ldb (byte 64 0) (* 8 (sha1-hasher-count state))))
         (pad (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
         (npad (1+ (mod (- 55 (sha1-hasher-fill state)) 64)))
         (out (make-array 20 :element-type '(unsigned-byte 8))))
    (setf (aref pad 0) #x80)
    (%sha1-update state pad 0 npad)
    (fill pad 0)
    (dotimes (i 8)
      (setf (aref pad i) (ldb (byte 8 (* 8 (- 7 i))) bits)))
    (%sha1-update state pad 0 8)
    (setf (sha1-hasher-done state) t)
    (let ((h (sha1-hasher-h state)))
      (dotimes (i 5 out)
        (let ((x (aref h i)))
          (setf (aref out (* 4 i)) (ldb (byte 8 24) x)
                (aref out (+ (* 4 i) 1)) (ldb (byte 8 16) x)
                (aref out (+ (* 4 i) 2)) (ldb (byte 8 8) x)
                (aref out (+ (* 4 i) 3)) (ldb (byte 8 0) x)))))))

(defun %sha1 (octets &optional (start 0) end)
  (%sha1-final (%sha1-update (%make-sha1-hasher) octets start end)))

;;; HMAC-SHA1 (RFC 2104, block 64 octets).

(defstruct (hmac-sha1-ctx (:constructor %make-hmac-sha1-ctx (inner outer-key))
                          (:copier nil))
  "Built-in incremental HMAC-SHA1 (MAKE-MAC-CTX with no backend). Interop
only (TOTP / HOTP, legacy protocols)."
  (inner nil :type sha1-hasher)
  (outer-key nil :type (simple-array (unsigned-byte 8) (64))))

(defun %make-hmac-sha1 (key)
  (let* ((key (if (> (length key) 64) (%sha1 key) key))
         (ipad (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x36))
         (opad (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x5c)))
    (dotimes (i (length key))
      (setf (aref ipad i) (logxor #x36 (aref key i))
            (aref opad i) (logxor #x5c (aref key i))))
    (%make-hmac-sha1-ctx (%sha1-update (%make-sha1-hasher) ipad 0 64) opad)))

(defun %hmac-sha1-final (ctx)
  (let ((outer (%sha1-update (%make-sha1-hasher) (hmac-sha1-ctx-outer-key ctx) 0 64)))
    (%sha1-final (%sha1-update outer (%sha1-final (hmac-sha1-ctx-inner ctx)) 0 20))))

;;; Protocol methods (the NIL-backend fallbacks are in sha256.lisp).

(defmethod backend-digest ((backend null) (algorithm (eql :sha1)) data &key (start 0) end)
  (%sha1 (%octets data) start end))

(defmethod backend-hmac ((backend null) (algorithm (eql :sha1)) key data &key (start 0) end)
  (let ((ctx (%make-hmac-sha1 (%octets key))))
    (%sha1-update (hmac-sha1-ctx-inner ctx) (%octets data) start end)
    (%hmac-sha1-final ctx)))

(defmethod make-hasher ((backend null) (algorithm (eql :sha1)))
  (%make-sha1-hasher))

(defmethod make-mac-ctx ((backend null) (algorithm (eql :sha1)) key)
  (%make-hmac-sha1 (%octets key)))

(defmethod update! ((ctx sha1-hasher) data &key (start 0) end)
  (%sha1-update ctx data start end))

(defmethod update! ((ctx hmac-sha1-ctx) data &key (start 0) end)
  (%sha1-update (hmac-sha1-ctx-inner ctx) data start end)
  ctx)

(defmethod finalize ((ctx sha1-hasher))
  (%sha1-final ctx))

(defmethod finalize ((ctx hmac-sha1-ctx))
  (%hmac-sha1-final ctx))
