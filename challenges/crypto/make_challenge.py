"""Generate the crypto challenge artifact: a flag encoded with two base64 layers."""
import base64
from pathlib import Path

flag = b"picoCTF{b4s3_64_d3c0d3d_tw1c3}"

# Two layers of base64 encoding.
layer1 = base64.b64encode(flag)
layer2 = base64.b64encode(layer1)

out = Path(__file__).parent / "cipher.txt"
out.write_bytes(layer2 + b"\n")

print(f"Wrote {out} ({out.stat().st_size} bytes)")
print(f"Flag: {flag.decode()}")

# Self-verify the intended solution path.
decoded = base64.b64decode(base64.b64decode(out.read_text().strip()))
assert decoded == flag, "double-base64 decode did not recover the flag"
print("Verified: base64 -d | base64 -d recovers the flag ✓")
