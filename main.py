"""
main.py
--------
CLI entrypoint for the Agentic CTF-Solving System.

Usage:
    python main.py --challenge challenges/example/challenge.txt \
                   --files challenges/example/binary \
                   [--network bridge]

The script:
  1. Reads the challenge description.
  2. Starts the Docker sandbox.
  3. Instantiates tools, the audit logger, and the LangGraph.
  4. Invokes the graph and streams events to the terminal.
  5. Prints the final result (flag or give-up message).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
import groq as groq_lib

# ── Logging setup (must happen before any ctf_agent imports) ──────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("docker").setLevel(logging.WARNING)

from ctf_agent.config import settings                       # noqa: E402
from ctf_agent.sandbox.manager import SandboxManager        # noqa: E402
from ctf_agent.tools.shell_tool import ShellTool            # noqa: E402
from ctf_agent.tools.file_tool import FileTool              # noqa: E402
from ctf_agent.tools.network_tool import NetworkTool        # noqa: E402
from ctf_agent.tools.script_tool import ScriptTool          # noqa: E402
from ctf_agent.logging.audit_logger import AuditLogger      # noqa: E402
from ctf_agent.graph import build_graph, make_initial_state  # noqa: E402

console = Console()


@click.command()
@click.option(
    "--challenge", "-c",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to the challenge description text file.",
)
@click.option(
    "--files", "-f",
    multiple=True,
    type=click.Path(exists=True),
    help="Challenge files to copy into the sandbox (repeatable).",
)
@click.option(
    "--network",
    default=settings.sandbox_network,
    show_default=True,
    help="Docker network mode: none | bridge | host.",
)
@click.option(
    "--max-iter",
    default=settings.max_iterations,
    show_default=True,
    type=int,
    help="Maximum number of agent iterations.",
)
def main(challenge: str, files: tuple[str, ...], network: str, max_iter: int) -> None:
    """Autonomous CTF-solving agent. Targets educational sandboxed challenges only."""

    # ── Load challenge ────────────────────────────────────────────────────
    challenge_text = Path(challenge).read_text(encoding="utf-8")
    challenge_files = list(files)

    console.print(
        Panel.fit(
            f"[bold cyan]🤖 Agentic CTF Solver[/]\n"
            f"Challenge: [white]{challenge}[/]\n"
            f"Files: {challenge_files or ['(none)']}\n"
            f"Network: [yellow]{network}[/]   Max-iter: [yellow]{max_iter}[/]",
            border_style="cyan",
        )
    )

    # ── Override settings that came from CLI ──────────────────────────────
    settings.sandbox_network = network
    settings.max_iterations = max_iter

    # ── Session logger ────────────────────────────────────────────────────
    audit = AuditLogger()
    audit.log_challenge(text=challenge_text, files=challenge_files)

    # ── Docker sandbox + tools ────────────────────────────────────────────
    with SandboxManager(
        challenge_files=challenge_files,
        network_mode=network,
    ) as sandbox:
        tools = [
            ShellTool(sandbox),
            FileTool(sandbox),
            NetworkTool(sandbox),
            ScriptTool(sandbox),
        ]

        # ── Build and run the LangGraph ───────────────────────────────────
        app = build_graph(tools=tools, audit=audit)
        initial_state = make_initial_state(
            challenge_text=challenge_text,
            challenge_files=challenge_files,
        )

        console.print("\n[bold]▶  Starting agent loop...[/]\n")

        final_state = None
        current_state = initial_state
        max_retries = 5
        try:
            # LangGraph 1.x stream_mode="values" yields the full accumulated
            # state snapshot after every node execution (not just the update).
            for state_snapshot in app.stream(current_state, stream_mode="values"):
                final_state = state_snapshot
                # The audit logger prints progress; we just track the latest state.
        except groq_lib.RateLimitError as exc:
            # Extract retry-after seconds from the error message if available
            import re, time
            wait_match = re.search(r'try again in ([\d.]+)s', str(exc))
            wait_secs = float(wait_match.group(1)) + 1.0 if wait_match else 10.0
            console.print(f"\n[yellow]⏳  Rate limit hit — waiting {wait_secs:.0f}s then retrying...[/]")
            audit.log_error("orchestrator", f"Rate limit: waiting {wait_secs}s")
            time.sleep(wait_secs)
            # Resume from last known state if available, otherwise from initial
            resume_state = final_state if final_state else initial_state
            for state_snapshot in app.stream(resume_state, stream_mode="values"):
                final_state = state_snapshot
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted by user.[/]")
        except Exception as exc:
            console.print(f"\n[bold red]Fatal error:[/] {exc}")
            logging.exception("Fatal error during graph execution")
            sys.exit(1)

    # ── Final result ──────────────────────────────────────────────────────
    console.print()
    if final_state and final_state.get("flag_confirmed"):
        flag = final_state.get("flag_candidate", "?")
        console.print(
            Panel.fit(
                f"[bold green]🏁  FLAG FOUND[/]\n\n[bold white]{flag}[/]",
                border_style="green",
            )
        )
        console.print(f"\nAudit log: [link]{audit._log_path}[/]")
    else:
        console.print(
            Panel.fit(
                "[bold red]Agent could not find the flag.[/]\n"
                f"Check the audit log: {audit._log_path}",
                border_style="red",
            )
        )
        sys.exit(2)


if __name__ == "__main__":
    main()
