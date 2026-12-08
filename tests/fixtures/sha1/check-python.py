# Second references: Python hashlib / hmac and PyCA agree with the Java gold.
#   uv run --with cryptography python tests/fixtures/sha1/check-python.py tests/fixtures/sha1/gold.sexp
import hashlib, hmac, re, sys
from cryptography.hazmat.primitives import hashes, hmac as pyca_hmac

def pyca(key, msg):
    d = hashes.Hash(hashes.SHA1()); d.update(msg)
    m = pyca_hmac.HMAC(key, hashes.SHA1()); m.update(msg)
    return d.finalize().hex(), m.finalize().hex()

text = open(sys.argv[1]).read()
cases = re.findall(r':key "([0-9a-f]*)" :msg "([0-9a-f]*)"\s*:sha1 "([0-9a-f]{40})" :hmac-sha1 "([0-9a-f]{40})"', text)
bad = 0
for key, msg, d, m in cases:
    k, b = bytes.fromhex(key), bytes.fromhex(msg)
    if (hashlib.sha1(b).hexdigest(), hmac.new(k, b, hashlib.sha1).hexdigest()) != (d, m) \
       or pyca(k, b) != (d, m):
        bad += 1
        print("mismatch:", key[:16], msg[:16])
print(f"{len(cases)} cases, {bad} mismatches")
sys.exit(1 if bad or not cases else 0)
