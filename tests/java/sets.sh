# Fixture sets for check.sh: check GOLD-FILE DIR GLOB...
check java-gold.sexp java '*cert.der' '*key*.der' csr.der '*.p12'
check java-gold.sexp lisp-made '*.der'
check_digest sha256 gold.sexp inputs.txt
check_digest sha512 gold.sexp inputs.txt sha512
check_digest sha1 gold.sexp inputs.txt sha1
check_jwk jwk java-gold.sexp inputs.tsv
