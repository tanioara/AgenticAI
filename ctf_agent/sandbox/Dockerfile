FROM ubuntu:22.04

LABEL maintainer="ctf-agent"
LABEL description="Minimal, hardened CTF analysis sandbox"

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Install analysis tools (no internet during challenge runs)
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Core file analysis (strings, objdump, nm are in binutils)
    file \
    binutils \
    # Hex tools (xxd is in vim-common, hexdump is in bsdmainutils)
    vim-common \
    bsdmainutils \
    # Crypto / encoding (base64, base32 are in coreutils)
    openssl \
    coreutils \
    # Network probing (disabled via --network=none by default)
    curl \
    netcat-openbsd \
    nmap \
    # Binary analysis
    ltrace \
    strace \
    gdb \
    # Text processing
    grep \
    gawk \
    sed \
    jq \
    # Python for scripting
    python3 \
    python3-pip \
    # Misc forensics
    unzip \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Install Python tools (lightweight crypto / format libs only)
RUN pip3 install --no-cache-dir \
    pycryptodome \
    requests

# Create an unprivileged user for running challenges
RUN useradd -m -u 1001 -s /bin/bash ctfuser

# Working directory (will be overridden by tmpfs mount)
WORKDIR /challenge

# Drop to unprivileged user
USER ctfuser

CMD ["sleep", "infinity"]

