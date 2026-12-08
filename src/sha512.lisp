(in-package #:crypto-protocol)

;;; Built-in SHA-512 (FIPS 180-4) and HMAC-SHA512 (RFC 2104), pure Lisp.
;;; Same rules as sha256.lisp: used when no backend is set; a loaded
;;; backend takes over. Two compression functions, same results:
;;;  - %SHA512-BLOCK64: (unsigned-byte 64) words, LOGAND-wrapped sums and
;;;    shifts. SBCL on 64-bit keeps these in machine words.
;;;  - %SHA512-BLOCK32: each word as two (unsigned-byte 32) halves. CCL, ECL
;;;    and ABCL box every 64-bit word as a bignum, which made the u64 code
;;;    about 100x slower there (CCL 1.1 MiB/s, ECL 0.8 MiB/s); halves keep
;;;    them in fixnums like SHA-256.
;;; The state H is 16 halves (hi, lo) in both cases.

(deftype %u64 () '(unsigned-byte 64))

(declaim (type (simple-array (unsigned-byte 64) (80)) +sha512-k+))
(defparameter +sha512-k+
  (make-array 80 :element-type '(unsigned-byte 64)
                 :initial-contents
                 '(#x428a2f98d728ae22 #x7137449123ef65cd #xb5c0fbcfec4d3b2f #xe9b5dba58189dbbc
                   #x3956c25bf348b538 #x59f111f1b605d019 #x923f82a4af194f9b #xab1c5ed5da6d8118
                   #xd807aa98a3030242 #x12835b0145706fbe #x243185be4ee4b28c #x550c7dc3d5ffb4e2
                   #x72be5d74f27b896f #x80deb1fe3b1696b1 #x9bdc06a725c71235 #xc19bf174cf692694
                   #xe49b69c19ef14ad2 #xefbe4786384f25e3 #x0fc19dc68b8cd5b5 #x240ca1cc77ac9c65
                   #x2de92c6f592b0275 #x4a7484aa6ea6e483 #x5cb0a9dcbd41fbd4 #x76f988da831153b5
                   #x983e5152ee66dfab #xa831c66d2db43210 #xb00327c898fb213f #xbf597fc7beef0ee4
                   #xc6e00bf33da88fc2 #xd5a79147930aa725 #x06ca6351e003826f #x142929670a0e6e70
                   #x27b70a8546d22ffc #x2e1b21385c26c926 #x4d2c6dfc5ac42aed #x53380d139d95b3df
                   #x650a73548baf63de #x766a0abb3c77b2a8 #x81c2c92e47edaee6 #x92722c851482353b
                   #xa2bfe8a14cf10364 #xa81a664bbc423001 #xc24b8b70d0f89791 #xc76c51a30654be30
                   #xd192e819d6ef5218 #xd69906245565a910 #xf40e35855771202a #x106aa07032bbd1b8
                   #x19a4c116b8d2d0c8 #x1e376c085141ab53 #x2748774cdf8eeb99 #x34b0bcb5e19b48a8
                   #x391c0cb3c5c95a63 #x4ed8aa4ae3418acb #x5b9cca4f7763e373 #x682e6ff3d6b2b8a3
                   #x748f82ee5defb2fc #x78a5636f43172f60 #x84c87814a1f0ab72 #x8cc702081a6439ec
                   #x90befffa23631e28 #xa4506cebde82bde9 #xbef9a3f7b2c67915 #xc67178f2e372532b
                   #xca273eceea26619c #xd186b8c721c0c207 #xeada7dd6cde0eb1e #xf57d4f7fee6ed178
                   #x06f067aa72176fba #x0a637dc5a2c898a6 #x113f9804bef90dae #x1b710b35131c471b
                   #x28db77f523047d84 #x32caab7b40c72493 #x3c9ebe0a15c9bebc #x431d67c49c100d4c
                   #x4cc5d4becb3e42b6 #x597f299cfc657e2a #x5fcb6fab3ad6faec #x6c44198c4a475817))
  "SHA-512 round constants (FIPS 180-4, 4.2.3).")

(declaim (type (simple-array (unsigned-byte 32) (160)) +sha512-k32+))
(defparameter +sha512-k32+
  (let ((k (make-array 160 :element-type '(unsigned-byte 32))))
    (dotimes (i 80 k)
      (setf (aref k (* 2 i)) (ldb (byte 32 32) (aref +sha512-k+ i))
            (aref k (1+ (* 2 i))) (ldb (byte 32 0) (aref +sha512-k+ i)))))
  "+SHA512-K+ as (hi, lo) halves.")

(defun %sha512-initial-state ()
  (let ((h (make-array 16 :element-type '(unsigned-byte 32))))
    (loop for x in '(#x6a09e667f3bcc908 #xbb67ae8584caa73b #x3c6ef372fe94f82b #xa54ff53a5f1d36f1
                     #x510e527fade682d1 #x9b05688c2b3e6c1f #x1f83d9abfb41bd6b #x5be0cd19137e2179)
          for i from 0 by 2
          do (setf (aref h i) (ldb (byte 32 32) x)
                   (aref h (1+ i)) (ldb (byte 32 0) x)))
    h))

(defstruct (sha512-hasher (:constructor %make-sha512-hasher ()) (:copier nil))
  "Built-in incremental SHA-512 (MAKE-HASHER with no backend). Feed it with
UPDATE!, finish with FINALIZE (64 octets, once)."
  (h (%sha512-initial-state) :type (simple-array (unsigned-byte 32) (16)))
  (buf (make-array 128 :element-type '(unsigned-byte 8))
       :type (simple-array (unsigned-byte 8) (128)))
  (fill 0 :type (integer 0 128))
  (count 0 :type unsigned-byte)
  ;; message schedule scratch for %SHA512-COMPRESS
  (w #+(and sbcl 64-bit) (make-array 80 :element-type '(unsigned-byte 64))
     #-(and sbcl 64-bit) (make-array 160 :element-type '(unsigned-byte 32))
     :type #+(and sbcl 64-bit) (simple-array (unsigned-byte 64) (80))
           #-(and sbcl 64-bit) (simple-array (unsigned-byte 32) (160)))
  (done nil :type boolean))

(defun %sha512-block64 (h w block offset)
  "Compress the 128 octets of BLOCK starting at OFFSET into H (16 halves),
with (unsigned-byte 64) words; W is scratch."
  (declare (type (simple-array (unsigned-byte 32) (16)) h)
           (type (simple-array (unsigned-byte 64) (80)) w)
           (type %octet-buffer block)
           (type (integer 0 #.(- array-dimension-limit 128)) offset)
           (optimize speed (safety 0)))
  (progn
    (macrolet ((wrap (form) `(the %u64 (logand #xffffffffffffffff ,form)))
               (shr (x n) `(the %u64 (ash (the %u64 ,x) ,(- n))))
               (rotr (x n)
                 #+sbcl `(the %u64 (sb-rotate-byte:rotate-byte ,(- n) (byte 64 0) (the %u64 ,x)))
                 #-sbcl `(the %u64 (logior (wrap (ash (the %u64 ,x) ,(- 64 n))) (shr ,x ,n))))
               (xor3 (a b c) `(the %u64 (logxor (the %u64 (logxor ,a ,b)) ,c)))
               (u64+ (&rest xs)
                 (reduce (lambda (a b) `(wrap (+ (the %u64 ,a) (the %u64 ,b)))) xs))
               (hget (i) `(the %u64 (logior (wrap (ash (aref h ,(* 2 i)) 32)) (aref h ,(1+ (* 2 i))))))
               (hadd (i x)
                 `(let ((v (u64+ (hget ,i) ,x)))
                    (declare (type %u64 v))
                    (setf (aref h ,(* 2 i)) (ldb (byte 32 32) v)
                          (aref h ,(1+ (* 2 i))) (ldb (byte 32 0) v)))))
      (dotimes (i 16)
        (let ((j (+ offset (* 8 i)))
              (x 0))
          (declare (type fixnum j) (type %u64 x))
          (dotimes (k 8)
            (setf x (wrap (logior (wrap (ash x 8)) (aref block (+ j k))))))
          (setf (aref w i) x)))
      (loop for i of-type (integer 16 80) from 16 below 80
            do (let* ((w15 (aref w (- i 15)))
                      (w2 (aref w (- i 2)))
                      (s0 (xor3 (rotr w15 1) (rotr w15 8) (shr w15 7)))
                      (s1 (xor3 (rotr w2 19) (rotr w2 61) (shr w2 6))))
                 (declare (type %u64 w15 w2 s0 s1))
                 (setf (aref w i) (u64+ (aref w (- i 16)) s0 (aref w (- i 7)) s1))))
      (let ((k +sha512-k+)
            (a (hget 0)) (b (hget 1)) (c (hget 2)) (d (hget 3))
            (e (hget 4)) (f (hget 5)) (g (hget 6)) (hh (hget 7)))
        (declare (type (simple-array (unsigned-byte 64) (80)) k)
                 (type %u64 a b c d e f g hh))
        (dotimes (i 80)
          (let* ((s1 (xor3 (rotr e 14) (rotr e 18) (rotr e 41)))
                 (ch (the %u64 (logxor (the %u64 (logand e f))
                                       (the %u64 (logand (the %u64 (logxor e #xffffffffffffffff)) g)))))
                 (t1 (u64+ hh s1 ch (aref k i) (aref w i)))
                 (s0 (xor3 (rotr a 28) (rotr a 34) (rotr a 39)))
                 (maj (xor3 (the %u64 (logand a b)) (the %u64 (logand a c)) (the %u64 (logand b c))))
                 (t2 (u64+ s0 maj)))
            (declare (type %u64 s1 ch t1 s0 maj t2))
            (setf hh g g f f e e (u64+ d t1) d c c b b a a (u64+ t1 t2))))
        (hadd 0 a) (hadd 1 b) (hadd 2 c) (hadd 3 d)
        (hadd 4 e) (hadd 5 f) (hadd 6 g) (hadd 7 hh))))
  h)

(defun %sha512-block32 (h w block offset)
  "Compress the 128 octets of BLOCK starting at OFFSET into H (16 halves),
each 64-bit word as (hi, lo) (unsigned-byte 32) halves; W is scratch."
  (declare (type (simple-array (unsigned-byte 32) (16)) h)
           (type (simple-array (unsigned-byte 32) (160)) w)
           (type %octet-buffer block)
           (type (integer 0 #.(- array-dimension-limit 128)) offset)
           (optimize speed (safety 0)))
  (macrolet ((m32 (form) `(the %u32 (logand #xffffffff ,form)))
             ;; X shifted left by S < 32, its high bits dropped first: a u32
             (shl (x s) `(the %u32 (ash (the %u32 (logand (the %u32 ,x) ,(1- (ash 1 (- 32 s))))) ,s)))
             (shr (x s) `(the %u32 (ash (the %u32 ,x) ,(- s))))
             ;; halves of the 64-bit (HI, LO) rotated right by N
             (rotr-hi (hi lo n)
               (if (< n 32)
                   `(the %u32 (logior (shr ,hi ,n) (shl ,lo ,(- 32 n))))
                   `(the %u32 (logior (shr ,lo ,(- n 32)) (shl ,hi ,(- 64 n))))))
             (rotr-lo (hi lo n)
               (if (< n 32)
                   `(the %u32 (logior (shr ,lo ,n) (shl ,hi ,(- 32 n))))
                   `(the %u32 (logior (shr ,hi ,(- n 32)) (shl ,lo ,(- 64 n))))))
             ;; halves of (HI, LO) shifted right by N < 32
             (shr-hi (hi lo n) (declare (ignore lo)) `(shr ,hi ,n))
             (shr-lo (hi lo n) `(the %u32 (logior (shr ,lo ,n) (shl ,hi ,(- 32 n)))))
             (xor3 (a b c) `(the %u32 (logxor (the %u32 (logxor ,a ,b)) ,c)))
             ;; a sum of at most 5 u32 values: < 2^35, a fixnum where they are wide
             (sum (&rest xs)
               (reduce (lambda (a b) `(%u32-op (+ ,a (the %u32 ,b)))) xs))
             ;; (values hi lo) of the 64-bit sum of (HI . LO) pairs
             (add64 ((&rest his) (&rest los))
               `(let ((lo (sum ,@los)))
                  (values (m32 (%u32-op (+ (sum ,@his) (ash lo -32)))) (m32 lo)))))
    (dotimes (i 32)
      (let ((j (+ offset (* 4 i))))
        (declare (type fixnum j))
        (setf (aref w i)
              (the %u32 (logior (the %u32 (logior (the %u32 (ash (aref block j) 24))
                                                  (the %u32 (ash (aref block (+ j 1)) 16))))
                                (the %u32 (logior (the %u32 (ash (aref block (+ j 2)) 8))
                                                  (aref block (+ j 3)))))))))
    (loop for i of-type (integer 16 80) from 16 below 80
          do (let* ((i2 (* 2 i))
                    (ah (aref w (- i2 30))) (al (aref w (- i2 29)))  ; w[i-15]
                    (bh (aref w (- i2 4))) (bl (aref w (- i2 3)))    ; w[i-2]
                    (s0h (xor3 (rotr-hi ah al 1) (rotr-hi ah al 8) (shr-hi ah al 7)))
                    (s0l (xor3 (rotr-lo ah al 1) (rotr-lo ah al 8) (shr-lo ah al 7)))
                    (s1h (xor3 (rotr-hi bh bl 19) (rotr-hi bh bl 61) (shr-hi bh bl 6)))
                    (s1l (xor3 (rotr-lo bh bl 19) (rotr-lo bh bl 61) (shr-lo bh bl 6))))
               (declare (type (integer 32 160) i2)
                        (type %u32 ah al bh bl s0h s0l s1h s1l))
               (multiple-value-bind (hi lo)
                   (add64 ((aref w (- i2 32)) s0h (aref w (- i2 14)) s1h)
                          ((aref w (- i2 31)) s0l (aref w (- i2 13)) s1l))
                 (setf (aref w i2) hi (aref w (1+ i2)) lo))))
    (let ((k +sha512-k32+)
          (ah (aref h 0)) (al (aref h 1)) (bh (aref h 2)) (bl (aref h 3))
          (ch (aref h 4)) (cl (aref h 5)) (dh (aref h 6)) (dl (aref h 7))
          (eh (aref h 8)) (el (aref h 9)) (fh (aref h 10)) (fl (aref h 11))
          (gh (aref h 12)) (gl (aref h 13)) (hh (aref h 14)) (hl (aref h 15)))
      (declare (type (simple-array (unsigned-byte 32) (160)) k)
               (type %u32 ah al bh bl ch cl dh dl eh el fh fl gh gl hh hl))
      (dotimes (i 80)
        (let* ((i2 (* 2 i))
               (s1h (xor3 (rotr-hi eh el 14) (rotr-hi eh el 18) (rotr-hi eh el 41)))
               (s1l (xor3 (rotr-lo eh el 14) (rotr-lo eh el 18) (rotr-lo eh el 41)))
               (chh (the %u32 (logxor (the %u32 (logand eh fh))
                                      (the %u32 (logand (the %u32 (logxor eh #xffffffff)) gh)))))
               (chl (the %u32 (logxor (the %u32 (logand el fl))
                                      (the %u32 (logand (the %u32 (logxor el #xffffffff)) gl)))))
               (s0h (xor3 (rotr-hi ah al 28) (rotr-hi ah al 34) (rotr-hi ah al 39)))
               (s0l (xor3 (rotr-lo ah al 28) (rotr-lo ah al 34) (rotr-lo ah al 39)))
               (majh (xor3 (the %u32 (logand ah bh)) (the %u32 (logand ah ch)) (the %u32 (logand bh ch))))
               (majl (xor3 (the %u32 (logand al bl)) (the %u32 (logand al cl)) (the %u32 (logand bl cl)))))
          (declare (type (integer 0 160) i2)
                   (type %u32 s1h s1l chh chl s0h s0l majh majl))
          (multiple-value-bind (t1h t1l)
              (add64 (hh s1h chh (aref k i2) (aref w i2))
                     (hl s1l chl (aref k (1+ i2)) (aref w (1+ i2))))
            (declare (type %u32 t1h t1l))
            (multiple-value-bind (t2h t2l) (add64 (s0h majh) (s0l majl))
              (declare (type %u32 t2h t2l))
              (setf hh gh hl gl
                    gh fh gl fl
                    fh eh fl el)
              (multiple-value-setq (eh el) (add64 (dh t1h) (dl t1l)))
              (setf dh ch dl cl
                    ch bh cl bl
                    bh ah bl al)
              (multiple-value-setq (ah al) (add64 (t1h t2h) (t1l t2l)))))))
      (macrolet ((fold (i hi lo)
                   `(multiple-value-bind (x y) (add64 ((aref h ,i) ,hi) ((aref h ,(1+ i)) ,lo))
                      (setf (aref h ,i) x (aref h ,(1+ i)) y))))
        (fold 0 ah al) (fold 2 bh bl) (fold 4 ch cl) (fold 6 dh dl)
        (fold 8 eh el) (fold 10 fh fl) (fold 12 gh gl) (fold 14 hh hl))))
  h)

(defmacro %sha512-compress (h w block offset)
  "The compression function that is fast on this Lisp."
  #+(and sbcl 64-bit) `(%sha512-block64 ,h ,w ,block ,offset)
  #-(and sbcl 64-bit) `(%sha512-block32 ,h ,w ,block ,offset))

(defun %sha512-update (state octets start end)
  "Feed OCTETS[START, END) into STATE. Only a simple octet vector is read in
place; any other octet vector is copied first."
  (when (stringp octets)
    (error 'crypto-key-error
           :message "expected octets; encode strings before calling crypto APIs"))
  (when (sha512-hasher-done state)
    (error 'crypto-error :message "SHA-512 hasher already finalized"))
  (let ((end (%check-range octets start end)))
    (unless (typep octets '%octet-buffer)
      (setf octets (coerce (subseq octets start end) '%octet-buffer)
            end (- end start)
            start 0))
    (let ((buf (sha512-hasher-buf state))
          (h (sha512-hasher-h state))
          (w (sha512-hasher-w state))
          (fill (sha512-hasher-fill state))
          (i start))
      (declare (type %octet-buffer octets)
               (type (integer 0 128) fill)
               (type (integer 0) i end))
      (when (plusp fill)
        (let ((n (min (- 128 fill) (- end i))))
          (replace buf octets :start1 fill :start2 i :end2 (+ i n))
          (incf fill n)
          (incf i n)
          (when (= fill 128)
            (%sha512-compress h w buf 0)
            (setf fill 0))))
      (when (zerop fill)
        (loop while (<= (+ i 128) end)
              do (%sha512-compress h w octets i)
                 (incf i 128))
        (replace buf octets :start1 0 :start2 i :end2 end)
        (setf fill (- end i)))
      (setf (sha512-hasher-fill state) fill)
      (incf (sha512-hasher-count state) (- end start))
      state)))

(defun %sha512-final (state)
  "Pad and finish STATE; return the 64-octet digest."
  (let* ((bits (ldb (byte 128 0) (* 8 (sha512-hasher-count state))))
         (pad (make-array 128 :element-type '(unsigned-byte 8) :initial-element 0))
         (npad (1+ (mod (- 111 (sha512-hasher-fill state)) 128)))
         (out (make-array 64 :element-type '(unsigned-byte 8))))
    (setf (aref pad 0) #x80)
    (%sha512-update state pad 0 npad)
    (fill pad 0)
    (dotimes (i 16)
      (setf (aref pad i) (ldb (byte 8 (* 8 (- 15 i))) bits)))
    (%sha512-update state pad 0 16)
    (setf (sha512-hasher-done state) t)
    (let ((h (sha512-hasher-h state)))
      (dotimes (i 16 out)
        (let ((x (aref h i)))
          (setf (aref out (* 4 i)) (ldb (byte 8 24) x)
                (aref out (+ (* 4 i) 1)) (ldb (byte 8 16) x)
                (aref out (+ (* 4 i) 2)) (ldb (byte 8 8) x)
                (aref out (+ (* 4 i) 3)) (ldb (byte 8 0) x)))))))

(defun %sha512 (octets &optional (start 0) end)
  (%sha512-final (%sha512-update (%make-sha512-hasher) octets start end)))

;;; HMAC-SHA512 (RFC 2104, block 128 octets).

(defstruct (hmac-sha512-ctx (:constructor %make-hmac-sha512-ctx (inner outer-key))
                            (:copier nil))
  "Built-in incremental HMAC-SHA512 (MAKE-MAC-CTX with no backend)."
  (inner nil :type sha512-hasher)
  (outer-key nil :type (simple-array (unsigned-byte 8) (128))))

(defun %make-hmac-sha512 (key)
  (let* ((key (if (> (length key) 128) (%sha512 key) key))
         (ipad (make-array 128 :element-type '(unsigned-byte 8) :initial-element #x36))
         (opad (make-array 128 :element-type '(unsigned-byte 8) :initial-element #x5c)))
    (dotimes (i (length key))
      (setf (aref ipad i) (logxor #x36 (aref key i))
            (aref opad i) (logxor #x5c (aref key i))))
    (%make-hmac-sha512-ctx (%sha512-update (%make-sha512-hasher) ipad 0 128) opad)))

(defun %hmac-sha512-final (ctx)
  (let ((outer (%sha512-update (%make-sha512-hasher) (hmac-sha512-ctx-outer-key ctx) 0 128)))
    (%sha512-final (%sha512-update outer (%sha512-final (hmac-sha512-ctx-inner ctx)) 0 64))))

;;; Protocol methods (the NIL-backend fallbacks are in sha256.lisp).

(defmethod backend-digest ((backend null) (algorithm (eql :sha512)) data &key (start 0) end)
  (%sha512 (%octets data) start end))

(defmethod backend-hmac ((backend null) (algorithm (eql :sha512)) key data &key (start 0) end)
  (let ((ctx (%make-hmac-sha512 (%octets key))))
    (%sha512-update (hmac-sha512-ctx-inner ctx) (%octets data) start end)
    (%hmac-sha512-final ctx)))

(defmethod make-hasher ((backend null) (algorithm (eql :sha512)))
  (%make-sha512-hasher))

(defmethod make-mac-ctx ((backend null) (algorithm (eql :sha512)) key)
  (%make-hmac-sha512 (%octets key)))

(defmethod update! ((ctx sha512-hasher) data &key (start 0) end)
  (%sha512-update ctx data start end))

(defmethod update! ((ctx hmac-sha512-ctx) data &key (start 0) end)
  (%sha512-update (hmac-sha512-ctx-inner ctx) data start end)
  ctx)

(defmethod finalize ((ctx sha512-hasher))
  (%sha512-final ctx))

(defmethod finalize ((ctx hmac-sha512-ctx))
  (%hmac-sha512-final ctx))
