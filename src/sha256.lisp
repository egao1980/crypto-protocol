(in-package #:crypto-protocol)

;;; Built-in SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104), pure Lisp.
;;; The fallback when no backend is set: with *CRYPTO-BACKEND* NIL,
;;; DIGEST / HMAC / MAKE-HASHER / MAKE-MAC-CTX still do :sha256. A loaded
;;; backend (ironclad, openssl) takes over, as it binds *CRYPTO-BACKEND*.
;;; :sha512 is in sha512.lisp, :sha1 in sha1.lisp, :md5 (digest only) in
;;; md5.lisp; others need a backend.
;;; Arithmetic: (unsigned-byte 32) with declared types; fixnum-declared
;;; sums where fixnums hold 2^58 (ECL then open-codes them).

(deftype %u32 () '(unsigned-byte 32))
(deftype %octet-buffer () '(simple-array (unsigned-byte 8) (*)))

(declaim (type (simple-array (unsigned-byte 32) (64)) +sha256-k+))
(defparameter +sha256-k+
  (make-array 64 :element-type '(unsigned-byte 32)
                 :initial-contents
                 '(#x428a2f98 #x71374491 #xb5c0fbcf #xe9b5dba5 #x3956c25b #x59f111f1 #x923f82a4 #xab1c5ed5
                   #xd807aa98 #x12835b01 #x243185be #x550c7dc3 #x72be5d74 #x80deb1fe #x9bdc06a7 #xc19bf174
                   #xe49b69c1 #xefbe4786 #x0fc19dc6 #x240ca1cc #x2de92c6f #x4a7484aa #x5cb0a9dc #x76f988da
                   #x983e5152 #xa831c66d #xb00327c8 #xbf597fc7 #xc6e00bf3 #xd5a79147 #x06ca6351 #x14292967
                   #x27b70a85 #x2e1b2138 #x4d2c6dfc #x53380d13 #x650a7354 #x766a0abb #x81c2c92e #x92722c85
                   #xa2bfe8a1 #xa81a664b #xc24b8b70 #xc76c51a3 #xd192e819 #xd6990624 #xf40e3585 #x106aa070
                   #x19a4c116 #x1e376c08 #x2748774c #x34b0bcb5 #x391c0cb3 #x4ed8aa4a #x5b9cca4f #x682e6ff3
                   #x748f82ee #x78a5636f #x84c87814 #x8cc70208 #x90befffa #xa4506ceb #xbef9a3f7 #xc67178f2))
  "SHA-256 round constants (FIPS 180-4, 4.2.2).")

(defstruct (sha256-hasher (:constructor %make-sha256-hasher ()) (:copier nil))
  "Built-in incremental SHA-256 (MAKE-HASHER with no backend). Feed it with
UPDATE!, finish with FINALIZE (32 octets, once)."
  (h (make-array 8 :element-type '(unsigned-byte 32)
                   :initial-contents '(#x6a09e667 #xbb67ae85 #x3c6ef372 #xa54ff53a
                                       #x510e527f #x9b05688c #x1f83d9ab #x5be0cd19))
     :type (simple-array (unsigned-byte 32) (8)))
  (buf (make-array 64 :element-type '(unsigned-byte 8))
       :type (simple-array (unsigned-byte 8) (64)))
  (fill 0 :type (integer 0 64))
  (count 0 :type unsigned-byte)
  (w (make-array 64 :element-type '(unsigned-byte 32))
     :type (simple-array (unsigned-byte 32) (64)))
  (done nil :type boolean))

(defmacro %u32-op (form)
  "FORM, an expression over u32 operands below 2^63 (a sum of a few, a shift
left by < 32), declared so where the Lisp can keep it unboxed: an untagged
machine word on SBCL 64-bit, a fixnum where fixnums are wide enough;
elsewhere FORM as is."
  #+(and sbcl 64-bit) `(the (unsigned-byte 64) ,form)
  #-(and sbcl 64-bit)
  (if (>= most-positive-fixnum (expt 2 58)) `(the fixnum ,form) form))

(defun %sha256-block (h w block offset)
  "Compress the 64 octets of BLOCK starting at OFFSET into H."
  (declare (type (simple-array (unsigned-byte 32) (8)) h)
           (type (simple-array (unsigned-byte 32) (64)) w)
           (type %octet-buffer block)
           (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (optimize speed (safety 0)))
  (macrolet ((shr (x n) `(the %u32 (ash (the %u32 ,x) ,(- n))))
             ;; SBCL: sb-rotate-byte, one rotate instruction on x86-64 and arm64
             (rotr (x n)
               #+sbcl `(the %u32 (sb-rotate-byte:rotate-byte ,(- n) (byte 32 0) (the %u32 ,x)))
               ;; masked before the shift: every value fits 32 bits, so a fixnum
               #-sbcl
               `(the %u32 (logior (the %u32 (ash (the %u32 (logand (the %u32 ,x) ,(1- (ash 1 n))))
                                                 ,(- 32 n)))
                                  (shr ,x ,n))))
             (xor3 (a b c) `(the %u32 (logxor (the %u32 (logxor ,a ,b)) ,c)))
             ;; one mask for the whole sum: at most 5 terms, < 2^35
             (u32+ (&rest xs)
               `(the %u32 (logand #xffffffff
                                  ,(reduce (lambda (a b) `(%u32-op (+ ,a (the %u32 ,b))))
                                           (cons `(the %u32 ,(first xs)) (rest xs))))))
             ;; ROTR(X,R1) ^ ROTR(X,R2) ^ ROTR(X,R3), and ROTR ^ ROTR ^ SHR
             (sig (x r1 r2 r3) `(xor3 (rotr ,x ,r1) (rotr ,x ,r2) (rotr ,x ,r3)))
             (ssig (x r1 r2 n) `(xor3 (rotr ,x ,r1) (rotr ,x ,r2) (shr ,x ,n))))
    (dotimes (i 16)
      (let ((j (+ offset (* 4 i))))
        (declare (type fixnum j))
        (setf (aref w i)
              (the %u32 (logior (the %u32 (logior (the %u32 (ash (aref block j) 24))
                                                  (the %u32 (ash (aref block (+ j 1)) 16))))
                                (the %u32 (logior (the %u32 (ash (aref block (+ j 2)) 8))
                                                  (aref block (+ j 3)))))))))
    (let ((k +sha256-k+)
          (a (aref h 0)) (b (aref h 1)) (c (aref h 2)) (d (aref h 3))
          (e (aref h 4)) (f (aref h 5)) (g (aref h 6)) (hh (aref h 7)))
      (declare (type (simple-array (unsigned-byte 32) (64)) k)
               (type %u32 a b c d e f g hh))
      (let ((bc (the %u32 (logxor b c))))
        (declare (type %u32 bc))
        (macrolet ((rnd (wi)
                     `(let* ((ch (the %u32 (logxor g (the %u32 (logand e (the %u32 (logxor f g)))))))
                             (t1 (u32+ hh (sig e 6 11 25) ch (aref k i) ,wi))
                             ;; Maj = b ^ ((a ^ b) & (b ^ c)); this round's a ^ b
                             ;; is the next round's b ^ c
                             (ab (the %u32 (logxor a b)))
                             (maj (the %u32 (logxor b (the %u32 (logand ab bc)))))
                             (t2 (u32+ (sig a 2 13 22) maj)))
                        (declare (type %u32 ch t1 ab maj t2))
                        (setf bc ab
                              hh g g f f e e (u32+ d t1) d c c b b a a (u32+ t1 t2)))))
          (loop for i of-type (integer 0 16) from 0 below 16
                do (rnd (aref w i)))
          ;; rounds 16-63 compute the message schedule as they use it
          (loop for i of-type (integer 16 64) from 16 below 64
                do (rnd (setf (aref w i)
                              (u32+ (aref w (- i 16)) (ssig (aref w (- i 15)) 7 18 3)
                                    (aref w (- i 7)) (ssig (aref w (- i 2)) 17 19 10)))))))
      (setf (aref h 0) (u32+ (aref h 0) a)
            (aref h 1) (u32+ (aref h 1) b)
            (aref h 2) (u32+ (aref h 2) c)
            (aref h 3) (u32+ (aref h 3) d)
            (aref h 4) (u32+ (aref h 4) e)
            (aref h 5) (u32+ (aref h 5) f)
            (aref h 6) (u32+ (aref h 6) g)
            (aref h 7) (u32+ (aref h 7) hh))))
  h)

(defun %check-range (octets start end)
  (let ((end (or end (length octets))))
    (unless (and (typep start '(integer 0)) (typep end '(integer 0))
                 (<= start end (length octets)))
      (error 'crypto-error
             :message (format nil "octet range [~s, ~s) is not within a vector of length ~d"
                              start end (length octets))))
    end))

(defun %sha256-update (state octets start end)
  "Feed OCTETS[START, END) into STATE. Only a simple octet vector is read in
place; any other octet vector is copied first."
  (when (stringp octets)
    (error 'crypto-key-error
           :message "expected octets; encode strings before calling crypto APIs"))
  (when (sha256-hasher-done state)
    (error 'crypto-error :message "SHA-256 hasher already finalized"))
  (let ((end (%check-range octets start end)))
    (unless (typep octets '%octet-buffer)
      (setf octets (coerce (subseq octets start end) '%octet-buffer)
            end (- end start)
            start 0))
    (let ((buf (sha256-hasher-buf state))
          (h (sha256-hasher-h state))
          (w (sha256-hasher-w state))
          (fill (sha256-hasher-fill state))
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
            (%sha256-block h w buf 0)
            (setf fill 0))))
      (when (zerop fill)
        (loop while (<= (+ i 64) end)
              do (%sha256-block h w octets i)
                 (incf i 64))
        (replace buf octets :start1 0 :start2 i :end2 end)
        (setf fill (- end i)))
      (setf (sha256-hasher-fill state) fill)
      (incf (sha256-hasher-count state) (- end start))
      state)))

(defun %sha256-final (state)
  "Pad and finish STATE; return the 32-octet digest."
  (let* ((bits (ldb (byte 64 0) (* 8 (sha256-hasher-count state))))
         (pad (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
         (npad (1+ (mod (- 55 (sha256-hasher-fill state)) 64)))
         (out (make-array 32 :element-type '(unsigned-byte 8))))
    (setf (aref pad 0) #x80)
    (%sha256-update state pad 0 npad)
    (fill pad 0)
    (dotimes (i 8)
      (setf (aref pad i) (ldb (byte 8 (* 8 (- 7 i))) bits)))
    (%sha256-update state pad 0 8)
    (setf (sha256-hasher-done state) t)
    (let ((h (sha256-hasher-h state)))
      (dotimes (i 8 out)
        (let ((x (aref h i)))
          (setf (aref out (* 4 i)) (ldb (byte 8 24) x)
                (aref out (+ (* 4 i) 1)) (ldb (byte 8 16) x)
                (aref out (+ (* 4 i) 2)) (ldb (byte 8 8) x)
                (aref out (+ (* 4 i) 3)) (ldb (byte 8 0) x)))))))

(defun %sha256 (octets &optional (start 0) end)
  (%sha256-final (%sha256-update (%make-sha256-hasher) octets start end)))

;;; HMAC-SHA256 (RFC 2104): H((K ^ opad) || H((K ^ ipad) || m)).

(defstruct (hmac-sha256-ctx (:constructor %make-hmac-sha256-ctx (inner outer-key))
                            (:copier nil))
  "Built-in incremental HMAC-SHA256 (MAKE-MAC-CTX with no backend)."
  (inner nil :type sha256-hasher)
  (outer-key nil :type (simple-array (unsigned-byte 8) (64))))

(defun %make-hmac-sha256 (key)
  (let* ((key (if (> (length key) 64) (%sha256 key) key))
         (ipad (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x36))
         (opad (make-array 64 :element-type '(unsigned-byte 8) :initial-element #x5c)))
    (dotimes (i (length key))
      (setf (aref ipad i) (logxor #x36 (aref key i))
            (aref opad i) (logxor #x5c (aref key i))))
    (%make-hmac-sha256-ctx (%sha256-update (%make-sha256-hasher) ipad 0 64) opad)))

(defun %hmac-sha256-final (ctx)
  (let ((outer (%sha256-update (%make-sha256-hasher) (hmac-sha256-ctx-outer-key ctx) 0 64)))
    (%sha256-final (%sha256-update outer (%sha256-final (hmac-sha256-ctx-inner ctx)) 0 32))))

;;; Protocol methods: a NIL backend is the built-in one.

(defun %no-backend (algorithm)
  (error 'crypto-error
         :message (format nil "*crypto-backend* is nil — load a crypto-backend-* system ~
(built in without one: :sha256, :sha512, :sha1 and :md5 (digest only), not ~s)" algorithm)))

(defmethod backend-digest ((backend null) algorithm data &key start end)
  (declare (ignore data start end))
  (%no-backend algorithm))

(defmethod backend-digest ((backend null) (algorithm (eql :sha256)) data &key (start 0) end)
  (%sha256 (%octets data) start end))

(defmethod backend-hmac ((backend null) algorithm key data &key start end)
  (declare (ignore key data start end))
  (%no-backend algorithm))

(defmethod backend-hmac ((backend null) (algorithm (eql :sha256)) key data &key (start 0) end)
  (let ((ctx (%make-hmac-sha256 (%octets key))))
    (%sha256-update (hmac-sha256-ctx-inner ctx) (%octets data) start end)
    (%hmac-sha256-final ctx)))

(defmethod make-hasher ((backend null) algorithm)
  (%no-backend algorithm))

(defmethod make-hasher ((backend null) (algorithm (eql :sha256)))
  (%make-sha256-hasher))

(defmethod make-mac-ctx ((backend null) algorithm key)
  (declare (ignore key))
  (%no-backend algorithm))

(defmethod make-mac-ctx ((backend null) (algorithm (eql :sha256)) key)
  (%make-hmac-sha256 (%octets key)))

(defmethod update! ((ctx sha256-hasher) data &key (start 0) end)
  (%sha256-update ctx data start end))

(defmethod update! ((ctx hmac-sha256-ctx) data &key (start 0) end)
  (%sha256-update (hmac-sha256-ctx-inner ctx) data start end)
  ctx)

(defmethod finalize ((ctx sha256-hasher))
  (%sha256-final ctx))

(defmethod finalize ((ctx hmac-sha256-ctx))
  (%hmac-sha256-final ctx))
