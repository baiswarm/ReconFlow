"""Safe, reusable way to run an external command.

- Arguments are passed as a list (never through a shell), so a target name can't inject commands.
- Every command has a timeout; the process is killed when it expires.
- Problems are returned in the result instead of crashing the program.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class CommandResult:
    args: list[str]
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str = ""          # set when the command could not be started or did not finish

    @property
    def ok(self) -> bool:
        return not self.error and not self.timed_out and self.returncode == 0


def is_installed(tool: str) -> bool:
    """True if an executable with this name is on PATH."""
    return shutil.which(tool) is not None


def run_command(args: list[str], timeout: float, input_text: str | None = None) -> CommandResult:
    """Run a command with a timeout and capture its output.

    input_text, if given, is sent to the command's standard input (e.g. a list of hosts).
    """
    result = CommandResult(args=list(args))
    try:
        completed = subprocess.run(args, input=input_text, capture_output=True, text=True,
                                   timeout=timeout, shell=False, check=False)
    except FileNotFoundError:
        result.error = f"'{args[0]}' is not installed or not on PATH."
    except subprocess.TimeoutExpired as exc:
        result.timed_out = True
        result.error = f"'{args[0]}' timed out after {timeout} seconds."
        result.stdout = _to_text(exc.stdout)
        result.stderr = _to_text(exc.stderr)
    except OSError as exc:
        result.error = f"Could not run '{args[0]}': {exc}"
    else:
        result.returncode = completed.returncode
        result.stdout = completed.stdout or ""
        result.stderr = completed.stderr or ""
    return result


def _to_text(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value
