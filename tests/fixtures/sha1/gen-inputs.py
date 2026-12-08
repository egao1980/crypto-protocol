# Deterministic random inputs for the SHA-1 / HMAC-SHA1 cross-check.
#   uv run python tests/fixtures/sha1/gen-inputs.py > tests/fixtures/sha1/inputs.txt
# Each line: "key-hex msg-hex"; "-" is the empty string. Edges of the
# 64-octet block (and its 56-octet padding limit), random lengths, keys
# shorter / equal / longer than the block.
import random

rng = random.Random(160)
msg_lengths = ([0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129, 191, 192]
               + [rng.randrange(0, 800) for _ in range(60)]
               + [1000, 4099, 16411])
key_lengths = [0, 1, 20, 32, 63, 64, 65, 100, 128, 200]
print("# key-hex msg-hex (gen-inputs.py, seed 160)")
for i, n in enumerate(msg_lengths):
    k = key_lengths[i % len(key_lengths)] if i < 40 else rng.randrange(0, 160)
    key = bytes(rng.randrange(256) for _ in range(k))
    msg = bytes(rng.randrange(256) for _ in range(n))
    print(key.hex() or "-", msg.hex() or "-")
