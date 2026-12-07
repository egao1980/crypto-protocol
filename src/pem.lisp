(in-package #:crypto-protocol)

;;; PEM (RFC 7468, with RFC 1421 headers read) on encoding-protocol base64.

(defun %pem-p (octets)
  "PEM text, as opposed to DER (which starts with a SEQUENCE tag)."
  (let ((first (find-if-not (lambda (b) (member b '(9 10 13 32))) octets)))
    (and first (/= first #x30))))

(defun %latin-1 (octets)
  (map 'string #'code-char octets))

(defun %lines (text)
  (loop with start = 0
        for nl = (position #\Newline text :start start)
        collect (string-right-trim '(#\Return #\Space #\Tab)
                                   (subseq text start (or nl (length text))))
        while nl
        do (setf start (1+ nl))))

(defun %pem-label (line prefix)
  "Label of a \"-----BEGIN X-----\" (PREFIX \"-----BEGIN \") line, or NIL."
  (let ((line (string-left-trim '(#\Space #\Tab) line)))
    (and (> (length line) (+ (length prefix) 5))
         (string= prefix line :end2 (length prefix))
         (string= "-----" line :start2 (- (length line) 5))
         (subseq line (length prefix) (- (length line) 5)))))

(defun %pem-blocks (octets)
  "→ list of (label headers der) for every PEM block in OCTETS. HEADERS is an
alist of RFC 1421 headers (\"Proc-Type\" . \"4,ENCRYPTED\")."
  (when (and asn1:*max-input-length* (> (length octets) asn1:*max-input-length*))
    (%format-error "PEM input of ~d octets is above asn1:*max-input-length*"
                   (length octets)))
  (with-untrusted-input ()
    (let ((lines (%lines (%latin-1 octets)))
          (blocks '()))
      (loop while lines
            do (let ((label (%pem-label (pop lines) "-----BEGIN ")))
                 (when label
                   (let ((headers '()) (body '()) (ended nil) (in-headers t))
                     (loop while lines
                           do (let ((line (pop lines)))
                                (cond ((%pem-label line "-----END ")
                                       (%expect (string= label (%pem-label line "-----END "))
                                                "PEM block ~s ends as ~s" label
                                                (%pem-label line "-----END "))
                                       (setf ended t)
                                       (return))
                                      ((and in-headers (position #\: line))
                                       (let ((colon (position #\: line)))
                                         (push (cons (subseq line 0 colon)
                                                     (string-trim " " (subseq line (1+ colon))))
                                               headers)))
                                      ((and in-headers headers (string= line ""))
                                       (setf in-headers nil))
                                      (t (setf in-headers nil)
                                         (push line body)))))
                     (%expect ended "PEM block ~s has no END line" label)
                     (let ((text (apply #'concatenate 'string (nreverse body))))
                       (push (list label (nreverse headers)
                                   (coerce (stack-encoding:decode text :encoding :base64
                                                                       :strict nil)
                                           'octets))
                             blocks))))))
      (nreverse blocks))))

(defun %encode-pem (label der)
  (with-output-to-string (s)
    (format s "-----BEGIN ~a-----~%" label)
    (when (plusp (length der))
      ;; RFC 7468 lines end in LF; stack-encoding wraps with CRLF (MIME), so the
      ;; unwrapped text is cut into 64-character lines here.
      (let ((text (stack-encoding:encode (%octets der) :encoding :base64)))
        (loop for i from 0 below (length text) by 64
              do (write-line text s :start i :end (min (length text) (+ i 64))))))
    (format s "-----END ~a-----~%" label)))

(defun decode-pem (data &key backend)
  "→ list of (label . der-octets), one per PEM block in DATA (string, octets or
pathname). Text outside the blocks is skipped. A broken block signals
CRYPTO-FORMAT-ERROR. BACKEND is ignored (PEM is in the protocol since 0.5.0)."
  (declare (ignore backend))
  (loop for (label nil der) in (%pem-blocks (%input-octets data))
        collect (cons label der)))

(defun encode-pem (label der &key backend)
  "→ PEM string for DER octets under LABEL (64-column base64)."
  (declare (ignore backend))
  (%encode-pem label der))
