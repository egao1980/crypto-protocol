# Second reference: Python hashlib / hmac agree with the Java gold.
#   uv run python tests/fixtures/sha512/check-python.py tests/fixtures/sha512/gold.sexp
import hashlib, hmac, re, sys

text = open(sys.argv[1]).read()
cases = re.findall(r':key "([0-9a-f]*)" :msg "([0-9a-f]*)"\s*:sha512 "([0-9a-f]{128})" :hmac-sha512 "([0-9a-f]{128})"', text)
bad = 0
for key, msg, d, m in cases:
    k, b = bytes.fromhex(key), bytes.fromhex(msg)
    if hashlib.sha512(b).hexdigest() != d or hmac.new(k, b, hashlib.sha512).hexdigest() != m:
        bad += 1
        print("mismatch:", key[:16], msg[:16])
print(f"{len(cases)} cases, {bad} mismatches")
sys.exit(1 if bad or not cases else 0)
