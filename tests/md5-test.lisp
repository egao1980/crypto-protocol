(in-package #:crypto-protocol/tests)

;;; Built-in MD5 (no backend). References:
;;;   RFC 1321 appendix A.5 test suite
;;;   Python hashlib.md5 for the patterned inputs (byte i = i mod 251),
;;;   1 MiB and the million-'a' message. Helpers come from sha256-test.lisp
;;;   and sha1-test.lisp.

(defun builtin-md5 (octets)
  (crypto-protocol:digest octets :algorithm :md5 :backend nil))

(defun patterned (n)
  (let ((v (make-array n :element-type '(unsigned-byte 8))))
    (dotimes (i n v) (setf (aref v i) (mod i 251)))))

(defun md5-both-ways (octets)
  "Hex digest one-shot and incremental; NIL when the two disagree."
  (let ((one (hex (builtin-md5 octets)))
        (inc (hex (chunked-sha256 octets 5 :ctx (crypto-protocol:make-hasher nil :md5)))))
    (and (string= one inc) one)))

(deftest md5-rfc1321-suite
  (loop for (in md) in '(("" "d41d8cd98f00b204e9800998ecf8427e")
                         ("a" "0cc175b9c0f1b6a831c399e269772661")
                         ("abc" "900150983cd24fb0d6963f7d28e17f72")
                         ("message digest" "f96b697d7cb7938d525a2f31aaf161d0")
                         ("abcdefghijklmnopqrstuvwxyz" "c3fcd3d76192e4007dfb496cca67e13b")
                         ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
                          "d174ab98d277d9f5a5611c2c9f419d9f")
                         ("12345678901234567890123456789012345678901234567890123456789012345678901234567890"
                          "57edf4a22be3c955ac49da2e2107b67a"))
        do (ok (equal md (md5-both-ways (ascii in))) (format nil "MD5(~s)" in))))

(deftest md5-block-boundaries
  (loop for (n md) in '((55 "6912ee65fff2d9f9ce2508cddf8bcda0")
                        (56 "51fdd1acda72405dfdfa03fcb85896d7")
                        (63 "48a6295221902e8e0938f773a7185e72")
                        (64 "b2d3f56bc197fd985d5965079b5e7148")
                        (65 "8bd7053801c768420faf816fadba971c")
                        (119 "1c772251899a7ff007400b888d6b2042")
                        (120 "b7ba1efc6022e9ed272f00b8831e26e6")
                        (127 "8402b21e7bc7906493bae0dac017f1f9")
                        (128 "37eff01866ba3f538421b30b7cbefcac")
                        (129 "46f986692847558fc38b0cece591c20f"))
        do (ok (equal md (md5-both-ways (patterned n))) (format nil "~d octets" n))))

(deftest md5-large-inputs
  (ok (equal "8f293a2f6c19b345152f7a49bb4c643c" (md5-both-ways (patterned (expt 2 20))))
      "1 MiB")
  (ok (equal "7707d6ae4e027c70eea2a935c2296f21"
             (md5-both-ways (make-array 1000000 :element-type '(unsigned-byte 8)
                                                :initial-element 97)))
      "million 'a'"))

(deftest md5-api-edges
  (let ((m (ascii "xxabcxx")))
    (ok (string= "900150983cd24fb0d6963f7d28e17f72"
                 (hex (crypto-protocol:digest m :algorithm :md5 :backend nil :start 2 :end 5)))
        ":start / :end")
    (ok (string= "900150983cd24fb0d6963f7d28e17f72"
                 (hex (builtin-md5 (make-array 3 :element-type '(unsigned-byte 8) :adjustable t
                                               :initial-contents (ascii "abc")))))
        "non-simple octet vector"))
  (let ((ctx (crypto-protocol:make-hasher nil :md5)))
    (crypto-protocol:finalize ctx)
    (ok (signals (crypto-protocol:update! ctx (ascii "a")) 'crypto-protocol:crypto-error)
        "finalized hasher"))
  (ok (signals (crypto-protocol:hmac (ascii "k") (ascii "m") :algorithm :md5 :backend nil)
          'crypto-protocol:crypto-error)
      "no built-in HMAC-MD5"))
