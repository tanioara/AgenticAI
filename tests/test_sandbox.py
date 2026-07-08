"""
tests/test_sandbox.py
----------------------
Unit tests for the SandboxManager (Docker integration).
Uses unittest.mock to avoid requiring a running Docker daemon.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch, call

import pytest

from ctf_agent.sandbox.manager import SandboxManager, SandboxError, ExecResult


@pytest.fixture
def mock_docker_client():
    """Patch _make_docker_client() for the duration of the test."""
    with patch("ctf_agent.sandbox.manager._make_docker_client") as mock_factory:
        client = MagicMock()
        mock_factory.return_value = client

        # Image exists check passes
        client.images.get.return_value = MagicMock()

        # Container mock
        container = MagicMock()
        container.short_id = "abc123"
        container.exec_run.return_value = (0, (b"hello\n", b""))
        client.containers.run.return_value = container

        yield client, container


class TestSandboxManager:
    def test_context_manager_starts_and_stops(self, mock_docker_client):
        client, container = mock_docker_client
        with SandboxManager():
            assert container.stop.call_count == 0
        container.stop.assert_called_once()

    def test_exec_returns_correct_output(self, mock_docker_client):
        _, container = mock_docker_client
        container.exec_run.return_value = (0, (b"ELF 64-bit", b""))

        with SandboxManager() as sb:
            result = sb.exec("file /challenge/binary")

        assert result.stdout == "ELF 64-bit"
        assert result.exit_code == 0
        assert result.success is True

    def test_exec_without_context_raises(self):
        with patch("ctf_agent.sandbox.manager._make_docker_client"):
            sb = SandboxManager()
            with pytest.raises(SandboxError, match="not running"):
                sb.exec("ls")

    def test_missing_image_raises_sandbox_error(self):
        with patch("ctf_agent.sandbox.manager._make_docker_client") as mock_factory:
            import docker.errors
            client = MagicMock()
            mock_factory.return_value = client
            client.images.get.side_effect = docker.errors.ImageNotFound("not found")

            with pytest.raises(SandboxError, match="not found"):
                with SandboxManager():
                    pass

    def test_exec_result_combined(self):
        r = ExecResult(stdout="out", stderr="err", exit_code=0)
        assert "out" in r.combined
        assert "err" in r.combined
