# Fixture sets for check.sh: check GOLD-FILE DIR GLOB...
check java-gold.sexp java '*cert.der' '*key*.der' csr.der '*.p12'
check java-gold.sexp lisp-made '*.der'
check_digest gold.sexp inputs.txt
