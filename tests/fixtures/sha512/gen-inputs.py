# Deterministic random inputs for the SHA-512 / HMAC-SHA512 cross-check.
#   uv run python tests/fixtures/sha512/gen-inputs.py > tests/fixtures/sha512/inputs.txt
# Each line: "key-hex msg-hex"; "-" is the empty string. Edges of the
# 128-octet block (and its 112-octet padding limit), random lengths, keys
# shorter / equal / longer than the block.
import random

rng = random.Random(512)
msg_lengths = ([0, 1, 3, 111, 112, 113, 127, 128, 129, 239, 240, 241, 255, 256, 257, 383, 384]
               + [rng.randrange(0, 800) for _ in range(60)]
               + [1000, 4099, 16411])
key_lengths = [0, 1, 32, 64, 127, 128, 129, 200, 255, 300]
print("# key-hex msg-hex (gen-inputs.py, seed 512)")
for i, n in enumerate(msg_lengths):
    k = key_lengths[i % len(key_lengths)] if i < 40 else rng.randrange(0, 320)
    key = bytes(rng.randrange(256) for _ in range(k))
    msg = bytes(rng.randrange(256) for _ in range(n))
    print(key.hex() or "-", msg.hex() or "-")
