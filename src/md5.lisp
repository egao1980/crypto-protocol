(in-package #:crypto-protocol)

;;; Built-in MD5 (RFC 1321), pure Lisp. Same rules as sha256.lisp: used
;;; when no backend is set; a loaded backend takes over.
;;; MD5 is legacy, for checksums and interop only: Quicklisp archive
;;; MD5s, Content-MD5 headers, old file manifests. It is broken
;;; (collisions in seconds): never use it for signatures, passwords,
;;; MACs or any new integrity check. No HMAC-MD5 is built in.

(defstruct (md5-hasher (:constructor %make-md5-hasher ()) (:copier nil))
  "Built-in incremental MD5 (MAKE-HASHER with no backend). Feed it with
UPDATE!, finish with FINALIZE (16 octets, once). Legacy checksums and
interop only: not for security."
  (h (make-array 4 :element-type '(unsigned-byte 32)
                   :initial-contents '(#x67452301 #xefcdab89 #x98badcfe #x10325476))
     :type (simple-array (unsigned-byte 32) (4)))
  (buf (make-array 64 :element-type '(unsigned-byte 8))
       :type (simple-array (unsigned-byte 8) (64)))
  (fill 0 :type (integer 0 64))
  (count 0 :type unsigned-byte)
  (w (make-array 16 :element-type '(unsigned-byte 32))
     :type (simple-array (unsigned-byte 32) (16)))
  (done nil :type boolean))

(defun %md5-block (h w block offset)
  "Compress the 64 octets of BLOCK starting at OFFSET into H."
  (declare (type (simple-array (unsigned-byte 32) (4)) h)
           (type (simple-array (unsigned-byte 32) (16)) w)
           (type %octet-buffer block)
           (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (optimize speed (safety 0)))
  (macrolet ((rotl (x n)
               #+sbcl `(the %u32 (sb-rotate-byte:rotate-byte ,n (byte 32 0) (the %u32 ,x)))
               #-sbcl
               `(the %u32 (logior (the %u32 (logand #xffffffff (%u32-op (ash (the %u32 ,x) ,n))))
                                  (the %u32 (ash (the %u32 ,x) ,(- n 32))))))
             ;; one mask for the whole sum: at most 4 terms, < 2^34
             (u32+ (&rest xs)
               `(the %u32 (logand #xffffffff
                                  ,(reduce (lambda (a b) `(%u32-op (+ ,a (the %u32 ,b))))
                                           (cons `(the %u32 ,(first xs)) (rest xs))))))
             ;; the 64 steps of RFC 1321 3.4, unrolled
             (steps ()
               (let ((k '(#xd76aa478 #xe8c7b756 #x242070db #xc1bdceee #xf57c0faf #x4787c62a
                          #xa8304613 #xfd469501 #x698098d8 #x8b44f7af #xffff5bb1 #x895cd7be
                          #x6b901122 #xfd987193 #xa679438e #x49b40821 #xf61e2562 #xc040b340
                          #x265e5a51 #xe9b6c7aa #xd62f105d #x02441453 #xd8a1e681 #xe7d3fbc8
                          #x21e1cde6 #xc33707d6 #xf4d50d87 #x455a14ed #xa9e3e905 #xfcefa3f8
                          #x676f02d9 #x8d2a4c8a #xfffa3942 #x8771f681 #x6d9d6122 #xfde5380c
                          #xa4beea44 #x4bdecfa9 #xf6bb4b60 #xbebfbc70 #x289b7ec6 #xeaa127fa
                          #xd4ef3085 #x04881d05 #xd9d4d039 #xe6db99e5 #x1fa27cf8 #xc4ac5665
                          #xf4292244 #x432aff97 #xab9423a7 #xfc93a039 #x655b59c3 #x8f0ccc92
                          #xffeff47d #x85845dd1 #x6fa87e4f #xfe2ce6e0 #xa3014314 #x4e0811a1
                          #xf7537e82 #xbd3af235 #x2ad7d2bb #xeb86d391))
                     (shifts #((7 12 17 22) (5 9 14 20) (4 11 16 23) (6 10 15 21)))
                     (vars (list 'a 'b 'c 'd))
                     (forms '()))
                 (dotimes (i 64 `(progn ,@(nreverse forms)))
                   (destructuring-bind (a b c d) vars
                     (multiple-value-bind (round j) (floor i 16)
                       (let ((f (ecase round
                                  (0 `(logxor ,d (the %u32 (logand ,b (the %u32 (logxor ,c ,d))))))
                                  (1 `(logxor ,c (the %u32 (logand ,d (the %u32 (logxor ,b ,c))))))
                                  (2 `(logxor (the %u32 (logxor ,b ,c)) ,d))
                                  (3 `(logxor ,c (the %u32 (logior ,b (the %u32 (logxor ,d #xffffffff))))))))
                             (g (ecase round
                                  (0 j)
                                  (1 (mod (+ (* 5 j) 1) 16))
                                  (2 (mod (+ (* 3 j) 5) 16))
                                  (3 (mod (* 7 j) 16)))))
                         (push `(setf ,a (u32+ ,b (rotl (u32+ ,a (the %u32 ,f) ,(nth i k) (aref w ,g))
                                                        ,(nth (mod j 4) (aref shifts round)))))
                               forms)))
                     (setf vars (list d a b c)))))))
    (dotimes (i 16)
      (let ((j (+ offset (* 4 i))))
        (declare (type fixnum j))
        (setf (aref w i)
              (the %u32 (logior (the %u32 (logior (aref block j)
                                                  (the %u32 (ash (aref block (+ j 1)) 8))))
                                (the %u32 (logior (the %u32 (ash (aref block (+ j 2)) 16))
                                                  (the %u32 (ash (aref block (+ j 3)) 24)))))))))
    (let ((a (aref h 0)) (b (aref h 1)) (c (aref h 2)) (d (aref h 3)))
      (declare (type %u32 a b c d))
      (steps)
      (setf (aref h 0) (u32+ (aref h 0) a)
            (aref h 1) (u32+ (aref h 1) b)
            (aref h 2) (u32+ (aref h 2) c)
            (aref h 3) (u32+ (aref h 3) d))))
  h)

(defun %md5-update (state octets start end)
  "Feed OCTETS[START, END) into STATE. Only a simple octet vector is read in
place; any other octet vector is copied first."
  (when (stringp octets)
    (error 'crypto-key-error
           :message "expected octets; encode strings before calling crypto APIs"))
  (when (md5-hasher-done state)
    (error 'crypto-error :message "MD5 hasher already finalized"))
  (let ((end (%check-range octets start end)))
    (unless (typep octets '%octet-buffer)
      (setf octets (coerce (subseq octets start end) '%octet-buffer)
            end (- end start)
            start 0))
    (let ((buf (md5-hasher-buf state))
          (h (md5-hasher-h state))
          (w (md5-hasher-w state))
          (fill (md5-hasher-fill state))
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
            (%md5-block h w buf 0)
            (setf fill 0))))
      (when (zerop fill)
        (loop while (<= (+ i 64) end)
              do (%md5-block h w octets i)
                 (incf i 64))
        (replace buf octets :start1 0 :start2 i :end2 end)
        (setf fill (- end i)))
      (setf (md5-hasher-fill state) fill)
      (incf (md5-hasher-count state) (- end start))
      state)))

(defun %md5-final (state)
  "Pad and finish STATE; return the 16-octet digest."
  (let* ((bits (ldb (byte 64 0) (* 8 (md5-hasher-count state))))
         (pad (make-array 64 :element-type '(unsigned-byte 8) :initial-element 0))
         (npad (1+ (mod (- 55 (md5-hasher-fill state)) 64)))
         (out (make-array 16 :element-type '(unsigned-byte 8))))
    (setf (aref pad 0) #x80)
    (%md5-update state pad 0 npad)
    (fill pad 0)
    ;; length: 64 bits, little-endian (RFC 1321 3.2)
    (dotimes (i 8)
      (setf (aref pad i) (ldb (byte 8 (* 8 i)) bits)))
    (%md5-update state pad 0 8)
    (setf (md5-hasher-done state) t)
    (let ((h (md5-hasher-h state)))
      (dotimes (i 4 out)
        (let ((x (aref h i)))
          (setf (aref out (* 4 i)) (ldb (byte 8 0) x)
                (aref out (+ (* 4 i) 1)) (ldb (byte 8 8) x)
                (aref out (+ (* 4 i) 2)) (ldb (byte 8 16) x)
                (aref out (+ (* 4 i) 3)) (ldb (byte 8 24) x)))))))

(defun %md5 (octets &optional (start 0) end)
  (%md5-final (%md5-update (%make-md5-hasher) octets start end)))

;;; Protocol methods (the NIL-backend fallbacks are in sha256.lisp).

(defmethod backend-digest ((backend null) (algorithm (eql :md5)) data &key (start 0) end)
  (%md5 (%octets data) start end))

(defmethod make-hasher ((backend null) (algorithm (eql :md5)))
  (%make-md5-hasher))

(defmethod update! ((ctx md5-hasher) data &key (start 0) end)
  (%md5-update ctx data start end))

(defmethod finalize ((ctx md5-hasher))
  (%md5-final ctx))
