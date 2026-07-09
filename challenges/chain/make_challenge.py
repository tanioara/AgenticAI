"""Hard crypto: reverse the flag, then wrap it in two layers of base64."""
import base64
from pathlib import Path

flag = b"picoCTF{ch41n3d_3nc0d1ng_ftw_7b2c}"

reversed_flag = flag[::-1]
encoded = base64.b64encode(base64.b64encode(reversed_flag))

out = Path(__file__).parent / "cipher.txt"
out.write_bytes(encoded + b"\n")

print(f"Wrote {out} ({out.stat().st_size} bytes)")
print(f"Flag: {flag.decode()}")

# Self-verify the intended solution path.
decoded = base64.b64decode(base64.b64decode(out.read_text().strip()))
recovered = decoded[::-1]
assert recovered == flag, "chained decode did not recover the flag"
print("Verified: base64 -d | base64 -d | rev recovers the flag ✓")
