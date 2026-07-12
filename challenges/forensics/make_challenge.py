"""Generate the forensics challenge: a zip archive with decoy files, one holding the flag."""
import zipfile
from pathlib import Path

flag = "picoCTF{h1dd3n_1n_th3_z1p_4rch1v3}"

here = Path(__file__).parent
archive = here / "secret.zip"

# Decoy files full of plausible-looking noise, plus one real file with the flag
# buried among ordinary log lines so a naive `cat` is not enough — `grep` wins.
decoys = {
    "readme.txt": "Nothing to see here. Move along.\n",
    "notes.txt": "TODO: rotate credentials\nTODO: patch the server\n",
    "data/config.ini": "[server]\nhost=10.0.0.4\nport=8080\ndebug=false\n",
    "data/access.log": "".join(
        f"192.168.1.{i} - - [09/Jul/2026] \"GET /index.html\" 200 512\n"
        for i in range(1, 40)
    ),
}

real_name = "data/backup/db_dump.log"
real_content = (
    "-- MySQL dump 10.13\n"
    "-- Host: localhost    Database: app\n"
    "INSERT INTO secrets VALUES (1, 'expired_token_abc');\n"
    f"-- recovery key: {flag}\n"
    "INSERT INTO secrets VALUES (2, 'expired_token_def');\n"
)

with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
    for name, content in decoys.items():
        zf.writestr(name, content)
    zf.writestr(real_name, real_content)

print(f"Wrote {archive} ({archive.stat().st_size} bytes)")
print(f"Flag: {flag}")

# Self-verify the intended solution path.
with zipfile.ZipFile(archive) as zf:
    found = any(flag in zf.read(n).decode() for n in zf.namelist())
assert found, "flag not present in any archived file"
print("Verified: unzip + grep recovers the flag ✓")
