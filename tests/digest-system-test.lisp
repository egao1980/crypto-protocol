(in-package #:crypto-protocol/tests)

;;; crypto-protocol/digest is what a user that only hashes loads.

(defun load-closure (name &optional seen)
  "The names of all the systems that loading the system NAME loads."
  (if (member name seen :test #'string=)
      seen
      (let ((seen (cons name seen)))
        (dolist (dependency (asdf:system-depends-on (asdf:find-system name)) seen)
          ;; "name" or (:version "name" "1.0")
          (setf seen (load-closure (if (consp dependency) (second dependency) dependency)
                                   seen))))))

(deftest digest-system-is-small
  (ok (equal '(#+sbcl "sb-rotate-byte" "crypto-protocol/digest")
             (load-closure "crypto-protocol/digest"))))
