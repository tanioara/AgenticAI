"""Create a fake binary with an embedded CTF flag for testing."""
import struct
import subprocess
import sys

flag = b'picoCTF{str1ngs_4r3_your_fr13nd_42abc}'

# Minimal ELF64 fake binary structure with embedded flag string
elf_header = (
    b'\x7fELF'           # magic
    b'\x02'              # 64-bit
    b'\x01'              # little endian
    b'\x01'              # ELF version
    b'\x00'              # OS/ABI
    b'\x00\x00\x00\x00\x00\x00\x00\x00'  # padding
    b'\x02\x00'          # ET_EXEC
    b'\x3e\x00'          # x86-64
    b'\x01\x00\x00\x00'  # version
) + b'\x00' * 100

# Padding junk + flag string embedded naturally
junk1 = b'This program cannot be run in DOS mode.\x00' * 3 + b'\x00' * 64
copyright_str = b'Copyright (C) 2024 CTF Challenge Author\x00'
junk2 = b'\x00' * 32
flag_str = b'The secret is: ' + flag + b'\x00'
junk3 = b'\x00' * 128
other_strings = b'main\x00__libc_start_main\x00puts\x00printf\x00exit\x00'

binary = elf_header + junk1 + copyright_str + junk2 + flag_str + junk3 + other_strings

with open('challenges/example/mystery', 'wb') as f:
    f.write(binary)

print(f'Created binary: {len(binary)} bytes')
print(f'Flag embedded: {flag.decode()}')

# Verify it's readable by strings
r = subprocess.run(['strings', 'challenges/example/mystery'], capture_output=True, text=True)
if flag.decode() in r.stdout:
    print('Verified: flag is extractable with strings command ✓')
else:
    print('strings output:', r.stdout[:300])
    sys.exit(1)
