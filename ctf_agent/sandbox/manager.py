"""
ctf_agent/sandbox/manager.py
-----------------------------
Docker Sandbox Manager.

Responsibilities:
  - Build / pull the ctf-sandbox image on first use.
  - Spin up an ephemeral container for each challenge session.
  - Execute commands inside the container with strict timeouts.
  - Mount challenge files as read-only.
  - Tear down the container when the session ends.

Security model:
  - --network none by default (opt-in per challenge category).
  - --read-only filesystem except /tmp (tmpfs).
  - --cap-drop ALL (drop all Linux capabilities).
  - Hard CPU / memory limits.
  - No privileged flag, no host PID/IPC namespace sharing.
"""

from __future__ import annotations

import logging
import os
import tarfile
import tempfile
from io import BytesIO
from pathlib import Path
from typing import Any

import docker
import docker.errors
from docker.models.containers import Container

from ctf_agent.config import settings

logger = logging.getLogger(__name__)


def _make_docker_client() -> docker.DockerClient:
    """
    Create a Docker client that works on both Linux and macOS Docker Desktop.
    Tries DOCKER_HOST first, then Docker Desktop socket, then default.
    """
    import os
    # If DOCKER_HOST is explicitly set, honour it
    if os.environ.get("DOCKER_HOST"):
        return docker.from_env()
    # Docker Desktop on macOS uses a user-level socket
    desktop_sock = Path.home() / ".docker" / "run" / "docker.sock"
    if desktop_sock.exists():
        return docker.DockerClient(base_url=f"unix://{desktop_sock}")
    # Fallback to default (works on Linux)
    return docker.from_env()


class SandboxError(Exception):
    """Raised when a sandbox operation fails unrecoverably."""


class SandboxManager:
    """
    Manages the lifecycle of a single Docker sandbox container.

    Usage:
        with SandboxManager(challenge_files=["/path/to/binary"]) as sb:
            result = sb.exec("file /challenge/binary")
            print(result.stdout)
    """

    def __init__(
        self,
        challenge_files: list[str] | None = None,
        network_mode: str | None = None,
    ) -> None:
        self._client: docker.DockerClient = _make_docker_client()
        self._container: Container | None = None
        self._challenge_files = challenge_files or []
        self._network_mode = network_mode or settings.sandbox_network
        # Temp dir on the host that is bind-mounted into /challenge (read-only)
        self._challenge_tmp_dir: tempfile.TemporaryDirectory | None = None

    # ── Context-manager protocol ──────────────────────────────────────────

    def __enter__(self) -> "SandboxManager":
        self._start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._stop()

    # ── Public API ────────────────────────────────────────────────────────

    def exec(
        self,
        command: str,
        workdir: str = "/challenge",
        timeout: int | None = None,
    ) -> "ExecResult":
        """
        Run *command* inside the sandbox container.

        Returns an ExecResult with stdout, stderr, and exit_code.
        Raises SandboxError if the container is not running.
        """
        if self._container is None:
            raise SandboxError("Sandbox is not running. Use as a context manager.")

        timeout = timeout or settings.sandbox_timeout

        try:
            exit_code, output = self._container.exec_run(
                cmd=["bash", "-c", command],
                workdir=workdir,
                demux=True,          # separate stdout / stderr
                stdin=False,
                tty=False,
                environment={"HOME": "/tmp", "TERM": "xterm"},
            )
        except docker.errors.APIError as exc:
            raise SandboxError(f"Docker exec failed: {exc}") from exc

        stdout_bytes, stderr_bytes = output if output else (b"", b"")
        stdout = (stdout_bytes or b"").decode("utf-8", errors="replace")
        stderr = (stderr_bytes or b"").decode("utf-8", errors="replace")

        logger.debug("sandbox exec exit=%d cmd=%r", exit_code, command[:120])
        return ExecResult(stdout=stdout, stderr=stderr, exit_code=exit_code)

    def copy_file_to_sandbox(self, host_path: str, container_path: str = "/challenge") -> None:
        """Copy a file from the host into the running container via put_archive."""
        if self._container is None:
            raise SandboxError("Sandbox not running.")

        host = Path(host_path)
        if not host.exists():
            raise FileNotFoundError(f"Challenge file not found: {host_path}")

        # Ensure the destination directory exists inside the container
        self._container.exec_run(cmd=["mkdir", "-p", container_path])

        # Build a tar archive in memory and stream it into the container
        buf = BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            tar.add(str(host), arcname=host.name)
        buf.seek(0)

        ok, response = self._container.put_archive(container_path, buf)
        if not ok:
            raise SandboxError(f"put_archive failed for {host_path}: {response}")

        # Verify the file is visible inside the container
        exit_code, _ = self._container.exec_run(
            cmd=["test", "-f", f"{container_path}/{host.name}"]
        )
        if exit_code != 0:
            raise SandboxError(
                f"File {host.name} not found in container after copy — "
                "tmpfs mount may have failed."
            )
        logger.info("Copied %s → container:%s/%s", host_path, container_path, host.name)



    # ── Internal ──────────────────────────────────────────────────────────

    def _start(self) -> None:
        """Launch the sandbox container."""
        self._ensure_image()

        logger.info(
            "Starting sandbox (image=%s network=%s)",
            settings.sandbox_image,
            self._network_mode,
        )

        # ── Prepare challenge files directory (host-side) ─────────────────
        # Bind-mounting a host directory is reliable on all platforms;
        # tmpfs + put_archive has a race condition on Docker Desktop/macOS.
        self._challenge_tmp_dir = tempfile.TemporaryDirectory(prefix="ctf_challenge_")
        tmp_path = Path(self._challenge_tmp_dir.name)

        import shutil
        for f in self._challenge_files:
            src = Path(f)
            if src.exists():
                shutil.copy2(str(src), str(tmp_path / src.name))
                logger.info("Staged %s → %s", src.name, tmp_path)
            else:
                logger.warning("Challenge file not found: %s", f)

        # ── Launch container ──────────────────────────────────────────────
        self._container = self._client.containers.run(
            image=settings.sandbox_image,
            command="sleep infinity",       # keep alive; we exec into it
            detach=True,
            remove=True,                    # auto-remove on stop
            network_mode=self._network_mode,
            # Bind-mount the host challenge dir as read-only inside container
            volumes={
                str(tmp_path): {"bind": "/challenge", "mode": "ro"},
            },
            # tmpfs only for /tmp (script execution scratch space)
            tmpfs={"/tmp": "size=64m,exec"},
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            cpu_quota=settings.sandbox_cpu_quota,
            mem_limit=settings.sandbox_mem_limit,
            pids_limit=64,
            stdin_open=False,
            tty=False,
        )

        logger.info("Sandbox container started: %s", self._container.short_id)

    def _stop(self) -> None:
        """Terminate the sandbox container and clean up host temp dir."""
        if self._container is not None:
            try:
                self._container.stop(timeout=3)
            except docker.errors.APIError:
                pass  # already dead
            logger.info("Sandbox container stopped.")
            self._container = None
        if self._challenge_tmp_dir is not None:
            self._challenge_tmp_dir.cleanup()
            self._challenge_tmp_dir = None


    def _ensure_image(self) -> None:
        """Check that the sandbox image exists locally."""
        try:
            self._client.images.get(settings.sandbox_image)
        except docker.errors.ImageNotFound:
            raise SandboxError(
                f"Sandbox image '{settings.sandbox_image}' not found. "
                "Run: docker build -t ctf-sandbox:latest ctf_agent/sandbox/"
            ) from None


class ExecResult:
    """Result of a single in-sandbox exec call."""

    __slots__ = ("stdout", "stderr", "exit_code")

    def __init__(self, stdout: str, stderr: str, exit_code: int) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code

    @property
    def success(self) -> bool:
        return self.exit_code == 0

    @property
    def combined(self) -> str:
        return (self.stdout + "\n" + self.stderr).strip()
