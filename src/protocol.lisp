(in-package #:crypto-protocol)

;;; Recipes (safe defaults) + hazmat GFs. Backends implement the generics.
;;; Shape: PyCA recipes/hazmat · JCA MessageDigest/Mac/Cipher · OpenSSL EVP.

(defclass crypto-backend () ()
  (:documentation "Base class for crypto-protocol backends."))

(defvar *crypto-backend* nil
  "Current crypto backend. Set by loading crypto-backend-* . When NIL, :sha256,
:sha512 and :sha1 digests and HMACs, and :md5 digests, use the built-in
pure-Lisp code (sha256.lisp, sha512.lisp, sha1.lisp, md5.lisp); a set backend
always takes over.")

(defconstant +seal-key-length+ 32)
(defconstant +seal-nonce-length+ 12)
(defconstant +seal-tag-length+ 16)

(defparameter +seal-magic+
  (make-array 7 :element-type '(unsigned-byte 8)
              :initial-contents (map 'list #'char-code "CLSEAL1"))
  "Magic prefix for seal/unseal blobs.")

(defun %octets (x)
  (etypecase x
    ((simple-array (unsigned-byte 8) (*)) x)
    ((vector (unsigned-byte 8))
     (coerce x '(simple-array (unsigned-byte 8) (*))))
    ((and vector (not string))
     (coerce x '(simple-array (unsigned-byte 8) (*))))
    (string
     (error 'crypto-key-error
            :message "expected octets; encode strings before calling crypto APIs"))))

(defun %ensure-backend (&optional (backend *crypto-backend*))
  (or backend
      (error 'crypto-error :message "*crypto-backend* is nil — load a crypto-backend-* system")))

;;; ---------------------------------------------------------------------------
;;; Hazmat generics
;;; ---------------------------------------------------------------------------

(defgeneric backend-digest (backend algorithm data &key start end)
  (:documentation "One-shot digest. ALGORITHM e.g. :sha256 :sha512 :blake2."))

(defgeneric backend-hmac (backend algorithm key data &key start end)
  (:documentation "One-shot HMAC. ALGORITHM is the hash, e.g. :sha256."))

(defgeneric backend-aead-encrypt (backend algorithm key plaintext &key nonce aad)
  (:documentation "→ (values ciphertext nonce tag). Nonce generated if NIL. TAG is
+SEAL-TAG-LENGTH+ (16) octets."))

(defgeneric backend-aead-decrypt (backend algorithm key ciphertext &key nonce tag aad)
  (:documentation "→ plaintext octets, or signal CRYPTO-AUTHENTICATION-ERROR.
TAG must be exactly +SEAL-TAG-LENGTH+ (16) octets, for every ALGORITHM: a
shorter or longer tag (or none) signals CRYPTO-AUTHENTICATION-ERROR before the
method runs (an :AROUND method on CRYPTO-BACKEND checks it), so a backend whose
cipher compares only the octets it is given cannot accept a truncated tag."))

(defun %check-aead-tag (tag)
  "TAG as octets, or CRYPTO-AUTHENTICATION-ERROR when it is not 16 octets."
  (let ((octets (and tag (not (stringp tag)) (typep tag 'vector) (%octets tag))))
    (unless (and octets (= (length octets) +seal-tag-length+))
      (error 'crypto-authentication-error
             :message (format nil "AEAD tag must be ~d octets, got ~:[none~;~:*~d~]"
                              +seal-tag-length+ (and octets (length octets)))))
    octets))

(defmethod backend-aead-decrypt :around ((backend crypto-backend) algorithm key ciphertext
                                         &key nonce tag aad)
  (declare (ignore algorithm key ciphertext nonce aad))
  (%check-aead-tag tag)
  (call-next-method))

(defgeneric backend-sign (backend algorithm key message &key)
  (:documentation "Sign MESSAGE with KEY. ALGORITHM is :ed25519, :ed448, :rsa-pss-sha256,
:ecdsa-p256-sha256, :ecdsa-p384-sha384, :ecdsa-p521-sha512 (or another curve / SHA pair,
such as :ecdsa-p384-sha256, found in certificates), :rsa-pkcs1-sha256,
:ml-dsa-44/65/87 or :slh-dsa-*. → signature octets."))

(defgeneric backend-verify (backend algorithm key message signature &key)
  (:documentation "Verify SIGNATURE. T on success; signal crypto-authentication-error
on a bad signature (fail closed)."))

(defgeneric backend-generate-key-pair (backend algorithm &key)
  (:documentation "→ (values private-key public-key) for ALGORITHM."))

(defgeneric make-hasher (backend algorithm)
  (:documentation "Incremental digest context. BACKEND NIL: the built-in one
(:sha256, :sha512, :sha1 and :md5 only)."))

(defgeneric make-mac-ctx (backend algorithm key)
  (:documentation "Incremental MAC context. BACKEND NIL: the built-in one
(:sha256, :sha512 and :sha1 only: HMAC-SHA256, HMAC-SHA512, HMAC-SHA1)."))

(defgeneric update! (ctx data &key start end)
  (:documentation "Feed DATA into hasher/MAC context. Returns CTX."))

(defgeneric finalize (ctx)
  (:documentation "Finish hasher/MAC; return digest octets."))

(defmethod backend-sign ((backend crypto-backend) algorithm key message &key)
  (declare (ignore algorithm key message))
  (error 'crypto-unsupported
         :message "backend-sign not implemented — load crypto-backend-ironclad"))

(defmethod backend-verify ((backend crypto-backend) algorithm key message signature &key)
  (declare (ignore algorithm key message signature))
  (error 'crypto-unsupported
         :message "backend-verify not implemented — load crypto-backend-ironclad"))

(defmethod backend-generate-key-pair ((backend crypto-backend) algorithm &key)
  (declare (ignore algorithm))
  (error 'crypto-unsupported
         :message "backend-generate-key-pair not implemented"))

;;; ---------------------------------------------------------------------------
;;; Facade (hazmat + recipes)
;;; ---------------------------------------------------------------------------

(defun digest (data &key (algorithm :sha256) (backend *crypto-backend*)
                      (start 0) end)
  "One-shot digest. Default ALGORITHM :sha256. With no backend (BACKEND and
*CRYPTO-BACKEND* NIL) :sha256, :sha512, :sha1 and :md5 use the built-in pure-Lisp
code; a set backend always takes over. :sha1 is for interop only (cache
keys, git object ids, TOTP): never for signatures. :md5 is legacy, for
checksums and interop only (Quicklisp archive MD5s): never for security."
  (backend-digest backend algorithm (%octets data)
                  :start start :end end))

(defun hmac (key data &key (algorithm :sha256) (backend *crypto-backend*)
                    (start 0) end)
  "One-shot HMAC. Default ALGORITHM :sha256 (HMAC-SHA256). With no backend
:sha256, :sha512 and :sha1 use the built-in HMACs; a set backend always
takes over. HMAC-SHA1 is for interop (TOTP, legacy protocols)."
  (backend-hmac backend algorithm (%octets key) (%octets data)
                :start start :end end))

(defun aead-encrypt (plaintext &key key (algorithm :aes-gcm) nonce aad
                                 (backend *crypto-backend*))
  "Hazmat AEAD encrypt. → (values ciphertext nonce tag).
Prefer SEAL for application data."
  (backend-aead-encrypt (%ensure-backend backend) algorithm (%octets key)
                        (%octets plaintext) :nonce nonce :aad aad))

(defun aead-decrypt (ciphertext &key key (algorithm :aes-gcm) nonce tag aad
                                  (backend *crypto-backend*))
  "Hazmat AEAD decrypt. Signals CRYPTO-AUTHENTICATION-ERROR on a bad tag, and on a
TAG that is not +SEAL-TAG-LENGTH+ (16) octets (truncated tags are refused)."
  (let ((tag (%check-aead-tag tag)))
    (backend-aead-decrypt (%ensure-backend backend) algorithm (%octets key)
                          (%octets ciphertext) :nonce nonce :tag tag :aad aad)))

(defun sign (message &key algorithm key (backend *crypto-backend*))
  "Hazmat sign. KEY is a PRIVATE-KEY, a backend key object or raw octets
(Ed25519 seed / public). ALGORITHM defaults to SIGNATURE-ALGORITHM-FOR-KEY when
KEY is a PRIVATE-KEY; other keys need it."
  (unless key
    (error 'crypto-key-error :message "sign requires :key"))
  (setf algorithm (%sign-algorithm "sign" algorithm key))
  (backend-sign (%ensure-backend backend) algorithm key
                (if (stringp message)
                    (error 'crypto-key-error
                           :message "expected octets; encode strings before calling crypto APIs")
                    (%octets message))))

(defun verify (message signature &key algorithm key (backend *crypto-backend*))
  "Hazmat verify. Signals CRYPTO-AUTHENTICATION-ERROR on a bad signature.
ALGORITHM defaults as in SIGN."
  (unless key
    (error 'crypto-key-error :message "verify requires :key"))
  (setf algorithm (%sign-algorithm "verify" algorithm key))
  (backend-verify (%ensure-backend backend) algorithm key
                  (if (stringp message)
                      (error 'crypto-key-error
                             :message "expected octets; encode strings before calling crypto APIs")
                      (%octets message))
                  (%octets signature)))

(defun generate-key-pair (algorithm &rest options &key (backend *crypto-backend*)
                                                     &allow-other-keys)
  "→ (values private public) for ALGORITHM. Other keyword OPTIONS go to the
backend. Defaults (2026-12): RSA keys get :bits *DEFAULT-RSA-BITS* (3072), :ec
keys :curve *DEFAULT-EC-CURVE* (:p-384). RSA under *MINIMUM-RSA-BITS* (2048)
signals CRYPTO-WEAK-KEY with restarts CONTINUE (make it anyway) and USE-VALUE
(other bits). PQ signature keys: :ml-dsa-44/65/87, :slh-dsa-*."
  (apply #'backend-generate-key-pair (%ensure-backend backend) algorithm
         (%key-pair-options algorithm
                            (loop for (k v) on options by #'cddr
                                  unless (eq k :backend) append (list k v)))))

(defun generate-key (&key (nbytes +seal-key-length+))
  "CSPRNG key material. Prefers secrets-protocol; falls back to Ironclad's OS
PRNG, then OpenSSL's RAND_bytes when cl+ssl is loaded (cl-stack-ssl) — also
when secrets-protocol is loaded without a backend (its SECRETS-ERROR). No
source: CRYPTO-ERROR (:cause that SECRETS-ERROR, if any)."
  (flet ((fn (package name)
           (let* ((p (find-package package))
                  (s (and p (find-symbol name p))))
             (and s (fboundp s) s))))
    (let ((secrets (fn :secrets-protocol "RANDOM-BYTES"))
          (secrets-error (let ((p (find-package :secrets-protocol)))
                           (and p (find-symbol "SECRETS-ERROR" p))))
          (cause nil))
      (when secrets
        (handler-case (return-from generate-key (funcall secrets nbytes))
          (error (c)
            (unless (and secrets-error (find-class secrets-error nil) (typep c secrets-error))
              (error c))
            (setf cause c))))
      (let ((source (or (fn :ironclad "RANDOM-DATA") (fn :cl+ssl "RANDOM-BYTES"))))
        (if source
            (funcall source nbytes)
            (error 'crypto-error :cause cause
                                 :message "no CSPRNG — load crypto-backend-ironclad or cl+ssl"))))))

(defun %pack-sealed (nonce ciphertext tag)
  (let* ((magic +seal-magic+)
         (out (make-array (+ (length magic) (length nonce)
                             (length ciphertext) (length tag))
                          :element-type '(unsigned-byte 8))))
    (replace out magic)
    (replace out nonce :start1 (length magic))
    (replace out ciphertext :start1 (+ (length magic) (length nonce)))
    (replace out tag :start1 (+ (length magic) (length nonce) (length ciphertext)))
    out))

(defun %unpack-sealed (sealed)
  (let* ((sealed (%octets sealed))
         (magic-len (length +seal-magic+))
         (min-len (+ magic-len +seal-nonce-length+ +seal-tag-length+)))
    (unless (>= (length sealed) min-len)
      (error 'crypto-authentication-error :message "sealed blob too short"))
    (unless (equalp (subseq sealed 0 magic-len) +seal-magic+)
      (error 'crypto-authentication-error :message "bad sealed magic"))
    (let* ((nonce-end (+ magic-len +seal-nonce-length+))
           (tag-start (- (length sealed) +seal-tag-length+)))
      (when (< tag-start nonce-end)
        (error 'crypto-authentication-error :message "sealed blob truncated"))
      (values (subseq sealed magic-len nonce-end)
              (subseq sealed nonce-end tag-start)
              (subseq sealed tag-start)))))

(defun seal (plaintext &key key aad (backend *crypto-backend*))
  "Recipe: AES-256-GCM sealed blob (magic||nonce||ct||tag). KEY (required) must be
32 octets: GENERATE-KEY makes one. Nonce is generated fresh. Prefer this over raw
AEAD-ENCRYPT."
  (unless key
    (error 'crypto-key-error :message "seal requires :key"))
  (let ((key (%octets key)))
    (unless (= (length key) +seal-key-length+)
      (error 'crypto-key-error
             :message (format nil "seal key must be ~d octets, got ~d"
                              +seal-key-length+ (length key))))
    (multiple-value-bind (ct nonce tag)
        (aead-encrypt plaintext :key key :algorithm :aes-gcm :aad aad
                                :backend backend)
      (%pack-sealed nonce ct tag))))

(defun unseal (sealed &key key aad (backend *crypto-backend*))
  "Recipe inverse of SEAL. Signals CRYPTO-AUTHENTICATION-ERROR on tamper/wrong key."
  (unless key
    (error 'crypto-key-error :message "unseal requires :key"))
  (let ((key (%octets key)))
    (unless (= (length key) +seal-key-length+)
      (error 'crypto-key-error
             :message (format nil "unseal key must be ~d octets, got ~d"
                              +seal-key-length+ (length key))))
    (multiple-value-bind (nonce ct tag) (%unpack-sealed sealed)
      (aead-decrypt ct :key key :algorithm :aes-gcm :nonce nonce :tag tag
                    :aad aad :backend backend))))
