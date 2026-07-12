"""Medium crypto: flag XOR-ed with a single unknown byte, then hex-encoded."""
from pathlib import Path

flag = b"picoCTF{x0r_1s_r3v3rs1bl3_4a91}"
key = 0x5A

cipher = bytes(b ^ key for b in flag)
out = Path(__file__).parent / "cipher.hex"
out.write_text(cipher.hex() + "\n")

print(f"Wrote {out} ({out.stat().st_size} bytes)")
print(f"Flag: {flag.decode()}")

# Self-verify the intended solution path: brute-force the single byte.
raw = bytes.fromhex(out.read_text().strip())
for k in range(256):
    pt = bytes(b ^ k for b in raw)
    if pt.startswith(b"picoCTF{"):
        assert pt == flag, "recovered wrong plaintext"
        print(f"Verified: single-byte XOR (key=0x{k:02x}) recovers the flag ✓")
        break
else:
    raise SystemExit("no key recovered the flag")
