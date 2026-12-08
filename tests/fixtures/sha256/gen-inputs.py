# Deterministic random inputs for the SHA-256 / HMAC-SHA256 cross-check.
#   uv run python tests/fixtures/sha256/gen-inputs.py > tests/fixtures/sha256/inputs.txt
# Each line: "key-hex msg-hex"; "-" is the empty string. Block-edge lengths,
# random lengths, keys shorter / equal / longer than the 64-octet block.
import random

rng = random.Random(23)
msg_lengths = ([0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 119, 120, 127, 128, 129, 191, 192]
               + [rng.randrange(0, 400) for _ in range(60)]
               + [1000, 4099, 16411])
key_lengths = [0, 1, 16, 32, 63, 64, 65, 100, 131, 200]
print("# key-hex msg-hex (gen-inputs.py, seed 23)")
for i, n in enumerate(msg_lengths):
    k = key_lengths[i % len(key_lengths)] if i < 40 else rng.randrange(0, 160)
    key = bytes(rng.randrange(256) for _ in range(k))
    msg = bytes(rng.randrange(256) for _ in range(n))
    print(key.hex() or "-", msg.hex() or "-")
