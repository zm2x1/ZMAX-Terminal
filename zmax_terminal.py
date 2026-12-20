"""ZMAX Terminal: interactive Windows terminal with PowerShell, CMD, and Python support."""
from __future__ import annotations

import subprocess
import sys
import os
import threading
import time
import codecs
import re
from dataclasses import dataclass
from pathlib import Path

try:
    from windows_process import ConPTY
except ImportError:  # non-Windows or missing module
    ConPTY = None  # type: ignore[assignment]

APP_VERSION = "2.0.0"


@dataclass(frozen=True)
class CommandResult:
    lines: tuple[str, ...] = ()
    tone: str = "normal"
    clear_screen: bool = False
    should_exit: bool = False


# ---------------------------------------------------------------------------
# Terminal engine — executes Windows commands via ConPTY (PowerShell/CMD/Python).
# ---------------------------------------------------------------------------

DANGEROUS_COMMANDS = {
    # destructive file/system operations
    "rm", "rmdir", "del", "erase", "rd", "deltree", "format", "fdisk",
    "shutdown", "restart", "reboot", "halt", "poweroff",
    "kill", "taskkill", "stop-computer", "restart-computer",
    "remove-item", "remove-itemproperty", "clear-recyclebin",
    # elevation / system-changing
    "sudo", "runas", "takeown", "icacls", "cacls", "attrib",
    "reg", "regedit", "bcdedit", "msconfig",
    # network / service changes
    "netsh", "net", "sc", "sc.exe", "systemctl", "service",
}

DANGEROUS_PATTERNS = (
    # redirection that overwrites system files
    (">", "/windows/"),
    (">>", "/windows/"),
    (">", "c:\\windows"),
    (">>", "c:\\windows"),
    # shell injection / chaining danger markers
    ("&&", "del"), ("&&", "rm"), ("||", "del"), ("||", "rm"),
    (";", "del"), (";", "rm"),
)


# Marker injected by RealTerminalEngine before each cwd sync so the UI can
# track the working directory without polluting visible output.
CWD_MARKER = "\x1b[?25lZMAX_CWD_MARKER"


def _utf8_env() -> dict:
    """Return a copy of os.environ with UTF-8 forced for child processes."""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["TERM"] = "xterm-256color"
    return env


class AnsiStreamCleaner:
    """Incrementally strips ANSI/VT control sequences from ConPTY output.

    Preserves readable spacing (e.g. CSI nC cursor-forward -> n spaces) and
    invokes an optional callback when a process sends a DSR cursor-position
    query (CSI 6n) so interactive CLIs like Codex never block waiting for it.
    """

    _OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
    _CSI_RE = re.compile(r"\x1b\[([0-9;?]*[ -/]*[@-~])")
    _PARTIAL_ESC_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*|\[[0-9;?]*[ -/]*)?$")

    def __init__(self, on_dsr=None) -> None:
        self._buf = ""
        self._on_dsr = on_dsr

    def feed(self, text: str, final: bool = False) -> str:
        if not text and not final:
            return ""
        data = self._buf + text
        self._buf = ""

        if not final:
            match = self._PARTIAL_ESC_RE.search(data)
            if match:
                self._buf = data[match.start():]
                data = data[:match.start()]

        # Respond to Device Status Report (\x1b[6n) queries if present.
        if "\x1b[6n" in data and self._on_dsr is not None:
            try:
                self._on_dsr()
            except Exception:
                pass

        # Strip OSC sequences (e.g. window title updates).
        data = self._OSC_RE.sub("", data)

        # Convert CSI sequences: keep cursor-forward spacing, strip the rest.
        def _replace_csi(match: re.Match[str]) -> str:
            seq = match.group(1)
            if seq.endswith("C") and seq[:-1].isdigit():
                count = min(int(seq[:-1]), 80)
                return " " * count
            return ""

        data = self._CSI_RE.sub(_replace_csi, data)
        data = data.replace("\r\n", "\n")
        data = data.replace("\r", "")
        return data


def _creation_flags() -> int:
    """Process creation flags: detach from console, create new process group."""
    flags = 0x00000008  # DETACHED_PROCESS
    if os.name == "nt":
        flags |= 0x00000200  # CREATE_NEW_PROCESS_GROUP
    return flags


class RealTerminalEngine:
    """Executes Windows commands through PowerShell, CMD, or Python.

    Every command runs against the host operating system. A dangerous-command
    guard requires explicit user confirmation before destructive actions run.
    """

    SHELL_POWERSHELL = "powershell"
    SHELL_CMD = "cmd"
    SHELL_PYTHON = "python"

    def __init__(self, shell_type: str = SHELL_POWERSHELL) -> None:
        if shell_type not in {self.SHELL_POWERSHELL, self.SHELL_CMD, self.SHELL_PYTHON}:
            raise ValueError(f"Unsupported shell type: {shell_type}")
        self.shell_type = shell_type
        self.command_history: list[str] = []
        self.command_count = 0
        self.cwd = str(Path.cwd())
        self._process: subprocess.Popen[str] | None = None
        self._pending_dangerous: str | None = None
        self._confirmed_dangerous = False

    # -- command guard -------------------------------------------------------

    def _is_dangerous(self, raw_command: str) -> bool:
        lowered = raw_command.strip().lower()
        if not lowered:
            return False
        first_token = lowered.split()[0]
        if first_token in DANGEROUS_COMMANDS:
            return True
        for marker, keyword in DANGEROUS_PATTERNS:
            if marker in lowered and keyword in lowered:
                return True
        return False

    def require_confirmation(self, raw_command: str) -> None:
        """Mark a dangerous command as awaiting explicit user confirmation."""
        self._pending_dangerous = raw_command.strip()
        self._confirmed_dangerous = False

    def is_awaiting_confirmation(self) -> bool:
        return self._pending_dangerous is not None

    def confirm_pending(self, raw_command: str) -> bool:
        """Return True if the user explicitly confirmed the pending command."""
        if self._pending_dangerous is None:
            return True
        if raw_command.strip().lower() in {"yes", "y", "confirm", "ok", "نعم", "تأكيد"}:
            self._confirmed_dangerous = True
            return True
        return False

    def clear_pending(self) -> None:
        self._pending_dangerous = None
        self._confirmed_dangerous = False

    # -- execution -----------------------------------------------------------

    def _build_command(self, raw_command: str) -> list[str]:
        if self.shell_type == self.SHELL_POWERSHELL:
            # Force UTF-8 input and output so Arabic and Unicode work cleanly.
            ps_prefix = (
                "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
                "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new(); "
            )
            return ["powershell", "-NoProfile", "-Command", ps_prefix + raw_command]
        if self.shell_type == self.SHELL_CMD:
            return ["cmd", "/c", f"chcp 65001 >nul && {raw_command}"]
        # python: unbuffered UTF-8 execution for live streaming output.
        return ["python", "-u", "-c", raw_command]

    def argv_for_interactive_shell(self) -> list[str]:
        """Build argv to launch a persistent interactive shell inside ConPTY."""
        if self.shell_type == self.SHELL_POWERSHELL:
            ps_init = (
                "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
                "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new()"
            )
            return ["powershell", "-NoProfile", "-NoExit", "-Command", ps_init]
        if self.shell_type == self.SHELL_CMD:
            return ["cmd", "/k", "chcp 65001 >nul"]
        return ["python", "-u", "-i"]

    def execute(self, raw_command: str) -> CommandResult:
        raw_command = raw_command.strip()
        if not raw_command:
            return CommandResult()

        # Confirmation gate for dangerous commands.
        if self._pending_dangerous is not None:
            if not self.confirm_pending(raw_command):
                self.clear_pending()
                return CommandResult(
                    ("[ blocked ] dangerous command cancelled by user.",), "warning"
                )
            raw_command = self._pending_dangerous
            # Do not clear yet: _confirmed_dangerous must survive the danger
            # re-check below so the confirmed command actually runs.

        # After explicit confirmation, do not re-block the same command.
        if not self._confirmed_dangerous and self._is_dangerous(raw_command):
            self.require_confirmation(raw_command)
            return CommandResult(
                (
                    f"[ DANGEROUS ] '{raw_command}' can modify or delete real files.",
                    "Type  yes  to confirm and run it, or anything else to cancel.",
                ),
                "danger_confirm",
            )

        self.clear_pending()

        self.command_history.append(raw_command)
        self.command_count += 1

        try:
            completed = subprocess.run(
                self._build_command(raw_command),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=self.cwd,
                timeout=60,
            )
        except FileNotFoundError as error:
            return CommandResult(
                (f"{self.shell_type}: interpreter not found: {error}",), "error"
            )
        except subprocess.TimeoutExpired as error:
            return CommandResult(
                (f"{self.shell_type}: command timed out after 60s: {error}",), "error"
            )
        except OSError as error:
            return CommandResult((f"{self.shell_type}: {error}",), "error")

        lines: list[str] = []
        if completed.stdout:
            lines.extend(completed.stdout.rstrip("\n").splitlines())
        if completed.stderr:
            lines.extend(completed.stderr.rstrip("\n").splitlines())
        if not lines:
            lines = ("(no output)",)
        if completed.returncode != 0:
            lines.append(f"(exit code {completed.returncode})")

        # Track working directory for cd / chdir support.
        if self.shell_type == self.SHELL_POWERSHELL:
            self._sync_powershell_cwd()
        elif self.shell_type == self.SHELL_CMD:
            self._sync_cmd_cwd()

        return CommandResult(tuple(lines), "normal" if completed.returncode == 0 else "error")

    def _sync_powershell_cwd(self) -> None:
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "(Get-Location).Path"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            )
            if result.returncode == 0 and result.stdout.strip():
                self.cwd = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass

    def _sync_cmd_cwd(self) -> None:
        try:
            result = subprocess.run(
                ["cmd", "/c", "cd"], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=15,
            )
            if result.returncode == 0 and result.stdout.strip():
                self.cwd = result.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            pass

    def prepare_command(self, raw_command: str) -> str | None:
        """Prepare a command for execution. Returns an optional temp path to clean up later."""
        # No temp files needed for direct argv execution.
        return None

    def argv_for_command(self, raw_command: str) -> list[str]:
        """Build the argument list for executing raw_command."""
        return self._build_command(raw_command)

    def extract_cwd_from_line(self, line: str) -> None:
        """Extract a new working directory from a cwd marker line."""
        marker = CWD_MARKER
        if marker in line:
            after = line.split(marker, 1)[1].strip()
            if after:
                self.cwd = after

    def change_directory(self, target: str) -> CommandResult:
        """Change the real working directory (used by cd / chdir)."""
        path = Path(target).expanduser()
        if not path.is_absolute():
            path = Path(self.cwd) / path
        try:
            path = path.resolve(strict=False)
        except OSError:
            return CommandResult((f"cd: cannot resolve '{target}'",), "error")
        if not path.is_dir():
            return CommandResult((f"cd: no such directory: {target}",), "error")
        self.cwd = str(path)
        return CommandResult()

    def stop(self) -> None:
        if self._process is not None:
            try:
                self._process.terminate()
            except OSError:
                pass
            self._process = None


class RealCommandWorker:
    """Streams a real command's output using ConPTY on Windows.

    On Windows, uses ConPTY (pseudo console) so the child process sees a real
    terminal — fixing "stdin is not a terminal" for interactive tools like
    Codex, python input(), PowerShell Read-Host, etc.

    Emits output via callbacks: on_line(text, tone), on_finished(exit_code).
    """

    def __init__(
        self,
        engine: RealTerminalEngine,
        raw_command: str,
        on_line: callable,
        on_finished: callable,
        argv_override: list[str] | None = None,
    ) -> None:
        self.engine = engine
        self.raw_command = raw_command
        self.argv_override = argv_override
        self.shell_type = engine.shell_type
        self.on_line = on_line
        self.on_finished = on_finished
        self._cancel = threading.Event()
        self._conpty = None
        self._proc = None
        self._job = None
        self._had_output = False
        self.exit_code = 1
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._pending = ""
        self._thread = None
        self._temp_path = None
        self._running = False

    # -- lifecycle -------------------------------------------------------

    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        """Begin running the command on a background thread."""
        self._running = True
        self._thread = threading.Thread(target=self.run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Cancel the running command."""
        self._cancel.set()
        conpty = self._conpty
        if conpty is not None:
            try:
                conpty.send_ctrl_c()
            except Exception:
                pass
            conpty.stop()
        elif self._proc is not None and self._proc.poll() is None:
            self._proc.kill()

    def send_input(self, text: str) -> bool:
        """Send text to the child process's stdin."""
        conpty = self._conpty
        if conpty is not None:
            # Windows ConPTY expects carriage return (\r) for Enter.
            return conpty.write_input(text + "\r")
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return False
        try:
            proc.stdin.write((text + "\n").encode("utf-8"))
            proc.stdin.flush()
            return True
        except (OSError, ValueError):
            return False

    def close_input(self) -> None:
        """Signal EOF to the child process's stdin."""
        conpty = self._conpty
        if conpty is not None:
            conpty.close_input()
            return
        proc = self._proc
        if proc is not None and proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass

    # -- output pumping ---------------------------------------------------

    def _emit(self, text: str, tone: str = "normal") -> None:
        if text:
            self._had_output = True
            self.on_line(text, tone)

    def _pump(self, stream, tone: str) -> None:
        """Pump text from a pipe stream (non-Windows fallback)."""
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        pending = ""
        try:
            while True:
                data = stream.read1(4096)
                pending += decoder.decode(data, final=not data)
                while pending:
                    pos = pending.find(CWD_MARKER) if tone == "normal" else -1
                    if pos >= 0:
                        self._emit(pending[:pos], tone)
                        pending = pending[pos:]
                        end = pending.find("\n")
                        if end < 0 and data:
                            break
                        end = end if end >= 0 else len(pending)
                        self.engine.extract_cwd_from_line(pending[:end].rstrip("\r"))
                        pending = pending[end + 1:]
                        continue
                    keep = 0
                    if data and tone == "normal":
                        for size in range(1, min(len(pending), len(CWD_MARKER) - 1) + 1):
                            if pending.endswith(CWD_MARKER[:size]):
                                keep = size
                    self._emit(pending[:-keep] if keep else pending, tone)
                    pending = pending[-keep:] if keep else ""
                    break
                if not data:
                    break
        finally:
            stream.close()

    def _pump_conpty(self) -> None:
        """Read ConPTY output, clean ANSI sequences, filter CWD markers, emit text chunks."""
        decoder = self._decoder
        pending = self._pending
        cwd_marker = CWD_MARKER
        cleaner = AnsiStreamCleaner(
            on_dsr=lambda: self._conpty.write_input("\x1b[1;1R") if self._conpty is not None else None
        )

        def emit(text: str, tone: str = "normal") -> None:
            if text:
                self._had_output = True
                self.on_line(text, tone)

        def flush_cleaned(raw_chunk: str, final: bool = False) -> None:
            cleaned = cleaner.feed(raw_chunk, final=final)
            if cleaned:
                emit(cleaned)

        try:
            while True:
                if self._cancel.is_set():
                    break
                data = self._conpty.read_available(4096)
                if data is None:
                    # No data available right now
                    if not self._conpty.is_running():
                        # Process exited — drain remaining output
                        while True:
                            drained = self._conpty.read_available(4096)
                            if not drained:
                                break
                            pending += decoder.decode(drained, final=False)
                        pending += decoder.decode(b"", final=True)
                        break
                    time.sleep(0.02)
                    continue
                if data == b"":
                    # EOF — flush decoder
                    pending += decoder.decode(b"", final=True)
                    break
                pending += decoder.decode(data, final=False)

                # Scan for CWD markers and emit text around them
                while True:
                    pos = pending.find(cwd_marker)
                    if pos >= 0:
                        flush_cleaned(pending[:pos])
                        pending = pending[pos:]
                        end = pending.find("\n")
                        if end < 0:
                            # Incomplete marker — wait for more data
                            break
                        end = end if end >= 0 else len(pending)
                        self.engine.extract_cwd_from_line(
                            pending[:end].rstrip("\r")
                        )
                        pending = pending[end + 1:]
                        continue
                    # No marker: keep only a possible partial marker at the end
                    keep = 0
                    for size in range(1, min(len(pending), len(cwd_marker)) + 1):
                        if pending.endswith(cwd_marker[:size]):
                            keep = size
                    flush_cleaned(pending[:-keep] if keep else pending)
                    pending = pending[-keep:] if keep else ""
                    break
        finally:
            if pending:
                flush_cleaned(pending, final=True)
            else:
                flush_cleaned("", final=True)
            self._pending = ""

    # -- main run loop ---------------------------------------------------

    def run(self) -> None:
        try:
            if self._cancel.is_set():
                self.exit_code = 130
                return
            self._temp_path = self.engine.prepare_command(self.raw_command)
            argv = self.argv_override or self.engine.argv_for_command(self.raw_command)

            if os.name == "nt" and ConPTY is not None:
                # Windows: use ConPTY so stdin is a real terminal
                conpty = ConPTY(width=120, height=40)
                try:
                    conpty.spawn(
                        argv,
                        self.engine.cwd,
                        _utf8_env(),
                    )
                except Exception as error:
                    self.on_line(f"{self.shell_type}: {error}\n", "error")
                    self.exit_code = 1
                    conpty.close()
                    return
                self._conpty = conpty

                # Pump output until the process exits or is cancelled
                self._pump_conpty()

                # If cancelled, terminate the process
                if self._cancel.is_set():
                    conpty.stop()
                    self.exit_code = 130
                else:
                    # Signal EOF to the child process
                    conpty.close_input()
                    # Wait for the exit code
                    self.exit_code = conpty.wait(0)
                    if self.exit_code < 0:
                        self.exit_code = conpty.wait(5000)
                    if self.exit_code < 0:
                        self.exit_code = 1
            else:
                # Non-Windows or missing ConPTY: keep the original subprocess.PIPE approach
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=self.engine.cwd,
                    env=_utf8_env(),
                    creationflags=_creation_flags(),
                )
                self._proc = proc
                pumps = []
                for stream, tone in ((proc.stdout, "normal"), (proc.stderr, "error")):
                    pump = threading.Thread(target=self._pump, args=(stream, tone), daemon=True)
                    pumps.append(pump)
                    pump.start()
                self.exit_code = proc.wait()
                self.close_input()
                for pump in pumps:
                    pump.join()

            if self._cancel.is_set():
                self.on_line("\n[ cancelled by user ]\n", "warning")
            elif not self._had_output and self.exit_code == 0:
                self.on_line("(no output)\n", "muted")
            elif self.exit_code:
                self.on_line(f"\n(exit code {self.exit_code})\n", "error")
        except Exception as error:
            self.on_line(f"{self.shell_type}: {error}\n", "error")
            self.exit_code = 1
        finally:
            self._running = False
            if self._conpty is not None:
                if self._conpty.is_running():
                    self._conpty.stop()
                self._conpty.close()
                self._conpty = None
            if self._proc is not None and self._proc.poll() is None:
                self._proc.kill()
                self._proc.wait()
            self._proc = None
            if self._temp_path:
                try:
                    os.unlink(self._temp_path)
                except OSError:
                    pass
            self.on_finished(self.exit_code, self.shell_type)


def run_core_self_test() -> int:
    engine = RealTerminalEngine(RealTerminalEngine.SHELL_POWERSHELL)
    assert engine._is_dangerous("rm -rf test_dir")
    assert engine._is_dangerous("del important.txt")
    assert not engine._is_dangerous("dir")
    engine.require_confirmation("rm -rf test_dir")
    assert engine.is_awaiting_confirmation()
    assert not engine.confirm_pending("no")
    assert engine.confirm_pending("نعم")
    engine.clear_pending()
    assert not engine.is_awaiting_confirmation()
    assert engine.argv_for_command("Write-Output 'hi'")[0] == "powershell"
    engine_cmd = RealTerminalEngine(RealTerminalEngine.SHELL_CMD)
    assert engine_cmd.argv_for_command("echo hi")[0] == "cmd"
    assert engine_cmd.change_directory(".").lines == ()
    cleaner = AnsiStreamCleaner()
    assert cleaner.feed("\x1b[32mhello\x1b[1Cworld\x1b[m\r\n") == "hello world\n"
    print("ZMAX core self-test passed.")
    return 0


import html
import os
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QKeyEvent, QPixmap, QRawFont, QTextCharFormat, QTextCursor, QTextLayout
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)


COLORS = {
    "normal": "#c7d7bd",
    "accent": "#a8ff60",
    "warning": "#ffbd69",
    "error": "#ff6b6b",
    "muted": "#70816c",
    "danger_confirm": "#ff4d4d",
}

# Header shell switcher (preserves the exact two-button header layout).
SHELL_BUTTON_LABELS = {
    RealTerminalEngine.SHELL_POWERSHELL: ("POWERSHELL", "PowerShell"),
    RealTerminalEngine.SHELL_CMD: ("CMD", "CMD"),
}

STATUS_NOTES_EN = (
    "Ready for interactive commands.",
    "ConPTY session available.",
    "Arabic UTF-8 input and output enabled.",
    "Safety confirmation active for destructive commands.",
)
STATUS_NOTES_AR = (
    "جاهز لتنفيذ الأوامر التفاعلية.",
    "جلسات ConPTY التفاعلية مفعّلة.",
    "إدخال وإخراج العربية (UTF-8) مفعّل.",
    "تأكيد الأوامر الخطرة مفعّل.",
)


def resource_path(relative: str) -> Path:
    """Resolve assets next to the script or inside a PyInstaller bundle."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative


class TerminalInput(QLineEdit):
    def __init__(self, history: Callable[[], list[str]], submit: Callable[[], None], clear: Callable[[], None], parent=None) -> None:
        super().__init__(parent)
        self._history = history
        self._history_index: int | None = None
        self._commands = ("help", "powershell", "cmd", "python", "interactive", "codex", "dir", "whoami", "cd", "clear", "exit")
        self.returnPressed.connect(submit)
        self._clear_screen = clear

    def event(self, event: QEvent) -> bool:
        if event.type() == QEvent.Type.KeyPress and event.key() == Qt.Key.Key_Tab:
            self.keyPressEvent(event)
            return True
        return super().event(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_L and event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self._clear_screen()
            event.accept()
            return
        if event.key() == Qt.Key.Key_Up:
            commands = self._history()
            if commands:
                if self._history_index is None:
                    self._history_index = len(commands)
                self._history_index = max(0, self._history_index - 1)
                self.setText(commands[self._history_index])
            event.accept()
            return
        if event.key() == Qt.Key.Key_Down:
            commands = self._history()
            if self._history_index is not None:
                self._history_index = min(len(commands), self._history_index + 1)
                self.setText(commands[self._history_index] if self._history_index < len(commands) else "")
            event.accept()
            return
        if event.key() == Qt.Key.Key_Tab:
            current = self.text().strip()
            matches = [command for command in self._commands if command.startswith(current)]
            if len(matches) == 1:
                self.setText(matches[0])
            event.accept()
            return
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self._history_index = None
        super().keyPressEvent(event)


class _WorkerSignals(QObject):
    """Thread-safe bridge from RealCommandWorker threads to the Qt UI thread."""

    output = Signal(str, str)
    finished = Signal(int, str)


class ZmaxTerminalWindow(QMainWindow):
    """Dark, bilingual desktop terminal for Windows (PowerShell, CMD, Python)."""

    def __init__(self) -> None:
        super().__init__()
        self.real_engine: RealTerminalEngine = RealTerminalEngine(RealTerminalEngine.SHELL_POWERSHELL)
        self._worker: RealCommandWorker | None = None
        self._worker_signals = _WorkerSignals(self)
        self._worker_signals.output.connect(self._on_worker_output)
        self._worker_signals.finished.connect(self._on_worker_finished)
        self.language = "en"
        self.arabic_font_family = self._find_arabic_font()
        self.translatable: list[tuple[QWidget, str, str]] = []
        self.setWindowTitle(f"ZMAX Terminal {APP_VERSION}")
        self.setMinimumSize(980, 680)
        self.resize(1240, 790)
        icon_path = resource_path("assets/character.jpeg")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))
        self.setStyleSheet(self._stylesheet())
        self._build_ui()
        self._apply_language()
        self._refresh_hint_and_prompt()
        self._show_boot_message()

    @staticmethod
    def _find_arabic_font() -> str:
        installed = {name.casefold(): name for name in QFontDatabase.families()}
        for requested in ("Tahoma", "Segoe UI", "Arial"):
            family = installed.get(requested.casefold())
            if family and QFontDatabase.WritingSystem.Arabic in QFontDatabase.writingSystems(family):
                if QRawFont.fromFont(QFont(family, 12)).supportsCharacter(ord("م")):
                    return family
        for family in QFontDatabase.families():
            if QFontDatabase.WritingSystem.Arabic in QFontDatabase.writingSystems(family):
                if QRawFont.fromFont(QFont(family, 12)).supportsCharacter(ord("م")):
                    return family
        return "Segoe UI"

    def _bind(self, widget: QWidget, english: str, arabic: str) -> QWidget:
        self.translatable.append((widget, english, arabic))
        return widget

    def _build_ui(self) -> None:
        self.root_widget = QWidget(self)
        root_layout = QVBoxLayout(self.root_widget)
        root_layout.setContentsMargins(18, 16, 18, 16)
        root_layout.setSpacing(14)
        self.setCentralWidget(self.root_widget)

        header = QFrame()
        header.setObjectName("Header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(18, 12, 18, 12)
        header_layout.setSpacing(12)
        logo = QLabel("ZMAX")
        logo.setObjectName("Logo")
        header_layout.addWidget(logo)
        self.tagline_label = self._bind(QLabel(), "TERMINAL  /  WINDOWS COMMAND INTERFACE", "طرفية أوامر ويندوز")
        self.tagline_label.setObjectName("Tagline")
        header_layout.addWidget(self.tagline_label)
        header_layout.addStretch(1)
        self.status_label = QLabel()
        self.status_label.setObjectName("Status")
        header_layout.addWidget(self.status_label)
        self.language_button = QPushButton()
        self.language_button.setObjectName("LanguageButton")
        self.language_button.clicked.connect(self.toggle_language)
        header_layout.addWidget(self.language_button)
        self.reset_button = QPushButton()
        self.reset_button.setObjectName("ResetButton")
        self.reset_button.clicked.connect(self.reset_session)
        header_layout.addWidget(self.reset_button)

        # Shell selector (keeps the exact two-button header layout).
        self.mode_caption = QLabel()
        self.mode_caption.setObjectName("SectionCaption")
        self._bind(self.mode_caption, "SHELL", "الطرفية")
        header_layout.addWidget(self.mode_caption)
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        self.mode_buttons: dict[str, QPushButton] = {}
        for shell_key, (english_label, arabic_label) in SHELL_BUTTON_LABELS.items():
            button = QPushButton()
            button.setObjectName(f"Mode_{shell_key}")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self._bind(button, english_label, arabic_label)
            button.setChecked(shell_key == self.real_engine.shell_type)
            button.clicked.connect(lambda _checked=False, s=shell_key: self._switch_shell(s))
            self.mode_group.addButton(button)
            self.mode_buttons[shell_key] = button
            header_layout.addWidget(button)
        root_layout.addWidget(header)

        body = QHBoxLayout()
        body.setSpacing(14)
        root_layout.addLayout(body, 1)
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setMinimumWidth(225)
        sidebar.setMaximumWidth(270)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 14, 14, 14)
        side.setSpacing(9)

        character_card = QFrame()
        character_card.setObjectName("Card")
        character_layout = QVBoxLayout(character_card)
        character_layout.setContentsMargins(10, 10, 10, 11)
        character_layout.setSpacing(8)
        self.character_image = QLabel()
        self.character_image.setObjectName("CharacterImage")
        self.character_image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.character_image.setAccessibleName("Root-chan character artwork")
        self.character_image.setPixmap(self._load_artwork("assets/character.jpeg", 182, 182))
        self.character_image.setMinimumHeight(150)
        self.character_image.setMaximumHeight(182)
        character_layout.addWidget(self.character_image)
        character_title = QLabel("ROOT-CHAN")
        character_title.setObjectName("CharacterTitle")
        character_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        character_layout.addWidget(character_title)
        self.root_quote = QLabel()
        self.root_quote.setObjectName("RootQuote")
        self.root_quote.setWordWrap(True)
        self.root_quote.setAlignment(Qt.AlignmentFlag.AlignCenter)
        character_layout.addWidget(self.root_quote)
        side.addWidget(character_card)

        self.navigation_group = QButtonGroup(self)
        self.navigation_group.setExclusive(True)
        self.nav_buttons: dict[str, QPushButton] = {}
        for page, english, arabic in (
            ("terminal", "⌘  TERMINAL", "الطرفية"),
            ("guide", "▤  COMMAND GUIDE", "دليل الأوامر"),
            ("about", "ⓘ  ABOUT ZMAX", "حول البرنامج"),
        ):
            button = QPushButton()
            button.setObjectName(f"Navigation_{page}")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self._bind(button, english, arabic)
            button.clicked.connect(lambda _checked=False, target=page: self.show_page(target))
            self.navigation_group.addButton(button)
            self.nav_buttons[page] = button
            side.addWidget(button)

        self.quick_caption = QLabel()
        self.quick_caption.setObjectName("SectionCaption")
        self._bind(self.quick_caption, "QUICK COMMANDS", "أوامر سريعة")
        side.addWidget(self.quick_caption)
        self.quick_buttons: dict[str, QPushButton] = {}
        quick_items = (
            ("help", "help", "⌘  help", "⌘  مساعدة"),
            ("neofetch", "dir", "⌘  dir", "⌘  عرض الملفات"),
            ("fortune", "whoami", "⌘  whoami", "⌘  المستخدم"),
        )
        for obj_key, command, english_label, arabic_label in quick_items:
            button = QPushButton()
            button.setObjectName(f"Quick_{obj_key}")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self._bind(button, english_label, arabic_label)
            button.clicked.connect(lambda _checked=False, text=command: self._run_quick_command(text))
            self.quick_buttons[obj_key] = button
            side.addWidget(button)

        stats = QFrame()
        stats.setObjectName("StatsCard")
        stats_layout = QVBoxLayout(stats)
        stats_layout.setContentsMargins(12, 10, 12, 10)
        stats_layout.setSpacing(6)
        self.stats_title = QLabel()
        self.stats_title.setObjectName("SectionCaption")
        self._bind(self.stats_title, "SESSION STATUS", "حالة الجلسة")
        stats_layout.addWidget(self.stats_title)
        self.command_count_label = QLabel()
        self.command_count_label.setObjectName("StatLine")
        stats_layout.addWidget(self.command_count_label)
        self.safe_count_label = QLabel()
        self.safe_count_label.setObjectName("StatLine")
        stats_layout.addWidget(self.safe_count_label)
        side.addWidget(stats)
        side.addStretch(1)
        self.shortcuts_label = self._bind(QLabel(), "Ctrl+L  clear screen\n↑ / ↓  command history\nTab  complete a command", "Ctrl+L  مسح الشاشة\n↑ / ↓  سجل الأوامر\nTab  إكمال الأمر")
        self.shortcuts_label.setObjectName("Muted")
        self.shortcuts_label.setWordWrap(True)
        side.addWidget(self.shortcuts_label)
        body.addWidget(sidebar)

        self.page_stack = QStackedWidget()
        self.page_stack.setObjectName("PageStack")
        body.addWidget(self.page_stack, 1)
        self.pages: dict[str, QWidget] = {}
        self._build_terminal_page()
        self._build_guide_page()
        self._build_about_page()
        self.show_page("terminal")

    def _build_terminal_page(self) -> None:
        page = QFrame()
        page.setObjectName("MainPanel")
        page.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        main_layout = QVBoxLayout(page)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)
        welcome = QFrame()
        welcome.setObjectName("WelcomeCard")
        welcome_layout = QHBoxLayout(welcome)
        welcome_layout.setContentsMargins(12, 12, 16, 12)
        welcome_layout.setSpacing(16)
        self.welcome_image = QLabel()
        self.welcome_image.setObjectName("WelcomeImage")
        self.welcome_image.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.welcome_image.setAccessibleName("ZMAX welcome artwork")
        self.welcome_image.setPixmap(self._load_artwork("assets/welcome.jpeg", 118, 136))
        self.welcome_image.setMinimumWidth(105)
        self.welcome_image.setMaximumWidth(118)
        welcome_layout.addWidget(self.welcome_image)
        welcome_copy = QVBoxLayout()
        welcome_copy.setSpacing(5)
        self.welcome_title = self._bind(QLabel(), "Welcome back, operator.", "مرحبًا بعودتك.")
        self.welcome_title.setObjectName("WelcomeTitle")
        welcome_copy.addWidget(self.welcome_title)
        self.welcome_blurb = self._bind(
            QLabel(),
            "Interactive Windows terminal for PowerShell, CMD, and Python.\nType <b>help</b> to see available commands.",
            "طرفية ويندوز تفاعلية لـ PowerShell وCMD وPython.\nاكتب <b>help</b> لعرض الأوامر المتاحة.",
        )
        self.welcome_blurb.setObjectName("WelcomeBlurb")
        self.welcome_blurb.setWordWrap(True)
        welcome_copy.addWidget(self.welcome_blurb)
        self.directory_label = QLabel(self.real_engine.cwd)
        self.directory_label.setObjectName("DirectoryBadge")
        self.directory_label.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        welcome_copy.addWidget(self.directory_label)
        welcome_copy.addStretch(1)
        welcome_layout.addLayout(welcome_copy, 1)
        main_layout.addWidget(welcome)
        terminal_header = QHBoxLayout()
        self.terminal_name = QLabel("zmax — powershell")
        self.terminal_name.setObjectName("TerminalTitle")
        terminal_header.addWidget(self.terminal_name)
        terminal_header.addStretch(1)
        self.terminal_hint = QLabel()
        self.terminal_hint.setObjectName("Muted")
        terminal_header.addWidget(self.terminal_hint)
        main_layout.addLayout(terminal_header)
        self.output = QTextEdit()
        self.output.setObjectName("TerminalOutput")
        self.output.setReadOnly(True)
        self.output.setAcceptRichText(False)
        self.output.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.output.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        self.output.document().setMaximumBlockCount(1200)
        self.output.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        main_layout.addWidget(self.output, 1)
        prompt_row = QHBoxLayout()
        prompt_row.setSpacing(8)
        self.prompt_label = QLabel("zmax [powershell]$")
        self.prompt_label.setObjectName("Prompt")
        self.prompt_label.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        prompt_row.addWidget(self.prompt_label)
        self.command_input = TerminalInput(self._active_history, self._submit_input, self.clear_screen, self)
        self.command_input.setObjectName("CommandInput")
        self.command_input.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
        self.command_input.setPlaceholderText("type a command, then press Enter")
        self.command_input.setAccessibleName("Terminal command input")
        prompt_row.addWidget(self.command_input, 1)
        self.run_button = QPushButton()
        self.run_button.setObjectName("RunButton")
        self._bind(self.run_button, "RUN  ↵", "تشغيل  ↵")
        self.run_button.clicked.connect(self._submit_input)
        prompt_row.addWidget(self.run_button)
        self.cancel_button = QPushButton()
        self.cancel_button.setObjectName("CancelButton")
        self._bind(self.cancel_button, "CANCEL", "إلغاء")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel_active_action)
        prompt_row.addWidget(self.cancel_button)
        main_layout.addLayout(prompt_row)
        self.pages["terminal"] = page
        self.page_stack.addWidget(page)
    def _build_guide_page(self) -> None:
        page = QFrame()
        page.setObjectName("MainPanel")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(22, 22, 22, 22)
        layout.setSpacing(12)
        self.guide_title = QLabel()
        self.guide_title.setObjectName("WelcomeTitle")
        layout.addWidget(self.guide_title)
        self.guide_description = self._bind(
            QLabel(),
            "Commands execute directly on Windows using interactive ConPTY sessions.",
            "تُنفّذ الأوامر مباشرة على ويندوز عبر جلسات ConPTY التفاعلية.",
        )
        self.guide_description.setObjectName("WelcomeBlurb")
        self.guide_description.setWordWrap(True)
        layout.addWidget(self.guide_description)
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)
        self.guide_items: dict[str, tuple[QLabel, QLabel]] = {}
        self.guide_items_data = {
            "help": ("Show the available commands.", "اعرض قائمة الأوامر المتاحة."),
            "powershell": ("Switch to the PowerShell shell.", "التبديل إلى طرفية PowerShell."),
            "cmd": ("Switch to the CMD shell.", "التبديل إلى طرفية CMD."),
            "python": ("Switch to the Python interpreter.", "التبديل إلى مفسر Python."),
            "interactive": ("Start a persistent interactive shell session.", "بدء جلسة تفاعلية مستمرة."),
            "codex": ("Run Codex CLI in an interactive terminal.", "تشغيل Codex داخل طرفية تفاعلية."),
            "dir": ("List files in the current directory.", "اعرض محتويات المجلد الحالي."),
            "cd": ("Change the current working directory.", "تغيير مجلد العمل الحالي."),
            "whoami": ("Display the current Windows user.", "عرض اسم مستخدم ويندوز الحالي."),
            "clear": ("Clear the terminal output.", "امسح مخرجات الطرفية."),
            "/eof": ("Close stdin for the running process.", "إنهاء الإدخال للعملية الجارية."),
            "/ctrlc": ("Send Ctrl+C to the running process.", "إرسال Ctrl+C للعملية الجارية."),
        }
        for index, (command, (english, arabic)) in enumerate(self.guide_items_data.items()):
            card = QFrame()
            card.setObjectName("GuideCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(12, 9, 12, 9)
            card_layout.setSpacing(4)
            command_label = QLabel(command)
            command_label.setObjectName("GuideCommand")
            command_label.setLayoutDirection(Qt.LayoutDirection.LeftToRight)
            description_label = QLabel()
            description_label.setObjectName("GuideDescription")
            description_label.setWordWrap(True)
            self._bind(description_label, english, arabic)
            card_layout.addWidget(command_label)
            card_layout.addWidget(description_label)
            self.guide_items[command] = (command_label, description_label)
            grid.addWidget(card, index // 2, index % 2)
        layout.addLayout(grid)
        self.guide_footer = self._bind(
            QLabel(),
            "Note: Destructive commands require explicit confirmation before running.",
            "ملاحظة: الأوامر الخطرة تتطلب تأكيدًا صريحًا قبل التنفيذ.",
        )
        self.guide_footer.setObjectName("Muted")
        self.guide_footer.setWordWrap(True)
        layout.addWidget(self.guide_footer)
        layout.addStretch(1)
        self.pages["guide"] = page
        self.page_stack.addWidget(page)

    def _build_about_page(self) -> None:
        page = QFrame()
        page.setObjectName("MainPanel")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(26, 26, 26, 26)
        layout.setSpacing(14)
        self.about_title = QLabel()
        self.about_title.setObjectName("WelcomeTitle")
        layout.addWidget(self.about_title)
        self.about_description = self._bind(
            QLabel(),
            "An interactive Windows terminal for PowerShell, CMD, and Python.",
            "طرفية ويندوز تفاعلية تدعم PowerShell وCMD وPython.",
        )
        self.about_description.setObjectName("WelcomeBlurb")
        self.about_description.setWordWrap(True)
        layout.addWidget(self.about_description)
        self.about_details = QLabel()
        self.about_details.setObjectName("AboutDetails")
        self.about_details.setWordWrap(True)
        layout.addWidget(self.about_details)
        layout.addStretch(1)
        self.pages["about"] = page
        self.page_stack.addWidget(page)

    @staticmethod
    def _load_artwork(relative: str, width: int, height: int) -> QPixmap:
        path = resource_path(relative)
        image = QPixmap(str(path)) if path.exists() else QPixmap()
        if image.isNull():
            return image
        return image.scaled(width, height, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)

    def show_page(self, page_name: str) -> None:
        if page_name not in self.pages:
            raise ValueError(f"Unknown ZMAX page: {page_name}")
        self.page_stack.setCurrentWidget(self.pages[page_name])
        self.nav_buttons[page_name].setChecked(True)
        if page_name == "terminal":
            self.command_input.setFocus()

    def toggle_language(self) -> None:
        self.language = "ar" if self.language == "en" else "en"
        self._apply_language()

    def _active_history(self) -> list[str]:
        return self.real_engine.command_history

    def _is_worker_running(self) -> bool:
        return self._worker is not None and self._worker.is_running()

    def _sync_execution_controls(self) -> None:
        arabic = self.language == "ar"
        running = self._is_worker_running()
        awaiting = self.real_engine.is_awaiting_confirmation()
        if running:
            self.run_button.setText("إرسال  ↵" if arabic else "SEND  ↵")
            self.cancel_button.setText("إيقاف" if arabic else "STOP")
            self.cancel_button.setEnabled(True)
            self.command_input.setPlaceholderText(
                "أرسل إدخالًا للعملية الجارية (/eof للإنهاء، /ctrlc للإيقاف)"
                if arabic
                else "send input to running process (/eof to close stdin, /ctrlc to interrupt)"
            )
            self.status_label.setText("● جارٍ التنفيذ" if arabic else "● RUNNING")
        elif awaiting:
            self.run_button.setText("تأكيد  ↵" if arabic else "CONFIRM  ↵")
            self.cancel_button.setText("إلغاء" if arabic else "CANCEL")
            self.cancel_button.setEnabled(True)
            self.command_input.setPlaceholderText(
                "اكتب نعم للتأكيد أو اضغط إلغاء"
                if arabic
                else "type yes to confirm or press Cancel"
            )
            self.status_label.setText("● بانتظار التأكيد" if arabic else "● AWAITING CONFIRM")
        else:
            self.run_button.setText("تشغيل  ↵" if arabic else "RUN  ↵")
            self.cancel_button.setText("إلغاء" if arabic else "CANCEL")
            self.cancel_button.setEnabled(False)
            self.command_input.setPlaceholderText(
                "اكتب أمرًا ثم اضغط Enter" if arabic else "type a command, then press Enter"
            )
            self.status_label.setText("● جاهز" if arabic else "● READY")
        for shell_key, btn in self.mode_buttons.items():
            btn.setEnabled(not running)
            btn.setChecked(shell_key == self.real_engine.shell_type)
        self.reset_button.setEnabled(not running)

    def _switch_shell(self, shell_type: str) -> None:
        if shell_type not in (RealTerminalEngine.SHELL_POWERSHELL, RealTerminalEngine.SHELL_CMD):
            return
        if self._is_worker_running():
            for shell_key, btn in self.mode_buttons.items():
                btn.setChecked(shell_key == self.real_engine.shell_type)
            self._append_output(
                "أوقف الأمر الجاري أولًا قبل تبديل الطرفية."
                if self.language == "ar"
                else "Stop the running command before switching shells.",
                "warning",
            )
            return
        if shell_type == self.real_engine.shell_type:
            return
        prev_cwd = self.real_engine.cwd
        self.real_engine = RealTerminalEngine(shell_type)
        self.real_engine.cwd = prev_cwd
        self._refresh_hint_and_prompt()
        self._sync_execution_controls()
        label = "PowerShell" if shell_type == RealTerminalEngine.SHELL_POWERSHELL else "CMD"
        self._append_output(
            f"تم التبديل إلى {label}." if self.language == "ar" else f"Switched to {label}.",
            "accent",
        )
        self.command_input.setFocus()

    def _apply_language(self) -> None:
        arabic = self.language == "ar"
        direction = Qt.LayoutDirection.RightToLeft if arabic else Qt.LayoutDirection.LeftToRight
        self.root_widget.setLayoutDirection(direction)
        for widget, english, arabic_text in self.translatable:
            widget.setText(arabic_text if arabic else english)
        self.language_button.setText("English" if arabic else "العربية")
        self.language_button.setAccessibleName("Switch to English" if arabic else "التبديل إلى العربية")
        self.reset_button.setText("إعادة ضبط الجلسة" if arabic else "RESET SESSION")
        self.status_label.setText("● جاهز" if arabic else "● READY")
        self.command_count_label.setText(self._command_count_text())
        self.root_quote.setText(self._current_root_quote())
        self.guide_title.setText("دليل الأوامر" if arabic else "Command guide")
        self.about_title.setText("عن ZMAX Terminal" if arabic else "About ZMAX Terminal")
        self.about_details.setText(
            "الإصدار " + APP_VERSION + "\nيشغّل أوامر PowerShell وCMD وPython عبر جلسات ConPTY التفاعلية.\nيدعم الإدخال والإخراج باللغة العربية (UTF-8)."
            if arabic else
            f"Version {APP_VERSION}\nRuns PowerShell, CMD, and Python via interactive ConPTY sessions.\nSupports Arabic UTF-8 input and output."
        )
        for _command, description in self.guide_items.values():
            description.setLayoutDirection(direction)
        self.guide_title.setLayoutDirection(direction)
        self.guide_description.setLayoutDirection(direction)
        self.guide_footer.setLayoutDirection(direction)
        self.about_title.setLayoutDirection(direction)
        self.about_description.setLayoutDirection(direction)
        self.about_details.setLayoutDirection(direction)
        for shell_key, button in self.mode_buttons.items():
            english_label, arabic_label = SHELL_BUTTON_LABELS[shell_key]
            button.setText(arabic_label if arabic else english_label)
            button.setChecked(shell_key == self.real_engine.shell_type)
        self._sync_execution_controls()
        self._refresh_hint_and_prompt()
        self.setStyleSheet(self._stylesheet())

    def _command_count_text(self) -> str:
        count = self.real_engine.command_count
        if self.language == "ar":
            return f"عدد الأوامر المنفذة  {count}"
        return f"commands issued   {count}"

    def _current_root_quote(self) -> str:
        index = self.real_engine.command_count % len(STATUS_NOTES_EN)
        if self.language == "ar":
            return STATUS_NOTES_AR[index]
        return STATUS_NOTES_EN[index]

    def _run_quick_command(self, command: str) -> None:
        self.show_page("terminal")
        self.run_command(command)

    def _show_boot_message(self) -> None:
        shell = self.real_engine.shell_type
        if self.language == "ar":
            lines = (
                (f"ZMAX Terminal [الإصدار {APP_VERSION}] — الطرفية: {shell}", "accent"),
                ("جلسات تفاعلية عبر ConPTY مع دعم اللغة العربية (UTF-8).", "muted"),
                ("اكتب help لعرض الأوامر المتاحة، أو interactive لبدء جلسة مستمرة.", "normal"),
                ("", "normal"),
            )
        else:
            lines = (
                (f"ZMAX Terminal [version {APP_VERSION}] — shell: {shell}", "accent"),
                ("Interactive ConPTY terminal with Arabic UTF-8 support.", "muted"),
                ("Type 'help' for commands, or 'interactive' for a persistent shell.", "normal"),
                ("", "normal"),
            )
        for line, tone in lines:
            self._append_output(line, tone)
    def _append_raw_output(self, text: str, tone: str = "normal") -> None:
        if not text:
            return
        cursor = self.output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        text_format = QTextCharFormat()
        text_format.setForeground(QColor(COLORS.get(tone, COLORS["normal"])))
        cursor.insertText(text, text_format)
        self.output.setTextCursor(cursor)
        self.output.ensureCursorVisible()

    def _append_output(self, line: str, tone: str = "normal") -> None:
        self._append_raw_output(line + "\n", tone)

    def _on_worker_output(self, text: str, tone: str) -> None:
        self._append_raw_output(text, tone)

    def _on_worker_finished(self, _exit_code: int, _shell_type: str) -> None:
        # Guard against a stale queued finished signal from an older worker.
        if self._worker is not None and self._worker.is_running():
            return
        self._worker = None
        self.command_count_label.setText(self._command_count_text())
        self._refresh_hint_and_prompt()
        self._sync_execution_controls()
        self.root_quote.setText(self._current_root_quote())
        self.command_input.setFocus()

    def _start_real_worker(self, raw_command: str, argv_override: list[str] | None = None) -> None:
        engine = self.real_engine
        if engine is None:
            return
        if self._is_worker_running():
            self._append_output(
                "هناك أمر قيد التشغيل بالفعل." if self.language == "ar" else "A command is already running.",
                "warning",
            )
            return
        engine.command_history.append(raw_command)
        engine.command_count += 1
        self.command_count_label.setText(self._command_count_text())
        worker = RealCommandWorker(
            engine,
            raw_command,
            on_line=lambda text, tone="normal": self._worker_signals.output.emit(text, tone),
            on_finished=lambda code, shell: self._worker_signals.finished.emit(code, shell),
            argv_override=argv_override,
        )
        self._worker = worker
        worker.start()
        self._sync_execution_controls()

    def cancel_active_action(self) -> None:
        if self._is_worker_running():
            assert self._worker is not None
            self._worker.stop()
            self._append_output(
                "[ جارٍ إيقاف الأمر... ]" if self.language == "ar" else "[ stopping command... ]",
                "warning",
            )
        elif self.real_engine.is_awaiting_confirmation():
            self.real_engine.clear_pending()
            self._append_output(
                "[ تم الإلغاء ] تم إلغاء الأمر الخطر بواسطة المستخدم."
                if self.language == "ar"
                else "[ blocked ] dangerous command cancelled by user.",
                "warning",
            )
            self._sync_execution_controls()
        self.command_input.setFocus()

    def _append_prompt(self, raw_command: str) -> None:
        cursor = self.output.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        shell = self.real_engine.shell_type
        cursor.insertHtml(
            '<span style="color:#a8ff60;font-weight:bold">zmax>'
            f'<span style="color:#70816c">[{shell}]</span>'
            f'<span style="color:#ffbd69"> {html.escape(self.real_engine.cwd)}</span>'
            f'<span style="color:#ffbd69">$</span> {html.escape(raw_command)}<br/>'
        )
        self.output.setTextCursor(cursor)
        self.output.ensureCursorVisible()

    def _refresh_hint_and_prompt(self) -> None:
        shell = self.real_engine.shell_type
        cwd_display = self.real_engine.cwd.replace(chr(92), "/")
        if self.language == "ar":
            hint = f"الطرفية: {shell} · جلسة تفاعلية"
            shell_stat = f"الطرفية  {shell}"
        else:
            hint = f"SHELL: {shell.upper()}  ·  INTERACTIVE"
            shell_stat = f"shell  {shell}"
        prompt = f"zmax>[{shell}] {cwd_display}$"
        self.terminal_name.setText(f"zmax — {shell}")
        self.terminal_hint.setText(hint)
        self.prompt_label.setText(prompt)
        self.directory_label.setText(self.real_engine.cwd)
        self.safe_count_label.setText(shell_stat)

    def _submit_input(self) -> None:
        raw = self.command_input.text()
        self.command_input.clear()
        self.run_command(raw)
        self.command_input.setFocus()

    def run_command(self, raw_command: str) -> None:
        raw_command = raw_command.strip()
        if not raw_command:
            return
        # When an interactive process is running, route input directly to stdin.
        if self._is_worker_running():
            assert self._worker is not None
            if raw_command == "/eof":
                self._worker.close_input()
                self._append_output("[ EOF sent to stdin ]", "muted")
                return
            if raw_command == "/ctrlc":
                if self._worker._conpty is not None:
                    self._worker._conpty.send_ctrl_c()
                    self._append_output("[ Ctrl+C sent ]", "warning")
                else:
                    self._worker.stop()
                return
            self._worker.send_input(raw_command)
            return
        self._append_prompt(raw_command)
        result = self._run_real_command(raw_command)
        if result.clear_screen:
            self.output.clear()
        else:
            for line in result.lines:
                self._append_output(line, result.tone)
        self.command_count_label.setText(self._command_count_text())
        self._refresh_hint_and_prompt()
        self._sync_execution_controls()
        self.root_quote.setText(self._current_root_quote())
        if result.should_exit:
            self.status_label.setText("● جارٍ إنهاء الجلسة" if self.language == "ar" else "● SESSION ENDING")
            QTimer.singleShot(350, self.close)

    def _run_real_command(self, raw_command: str) -> CommandResult:
        """Execute a command in the REAL terminal mode via ConPTY worker.

        Handles shell switching (powershell / cmd / python), interactive shell
        sessions, cd, clear, confirmation of dangerous commands, and help.
        """
        engine = self.real_engine
        if engine is None:
            return CommandResult(("Real terminal engine not initialised.",), "error")

        lower = raw_command.lower()

        # Dangerous-command confirmation flow (checked first so user replies are handled).
        if engine.is_awaiting_confirmation():
            if engine.confirm_pending(raw_command):
                pending = engine._pending_dangerous
                engine.clear_pending()
                if pending:
                    self._start_real_worker(pending)
                return CommandResult()
            engine.clear_pending()
            return CommandResult(
                (
                    "[ تم الإلغاء ] تم إلغاء الأمر الخطر بواسطة المستخدم."
                    if self.language == "ar"
                    else "[ blocked ] dangerous command cancelled by user.",
                ),
                "warning",
            )

        if lower in {"clear", "cls"}:
            return CommandResult(clear_screen=True)
        if lower in {"exit", "logout", "quit"}:
            return CommandResult(
                ("جارٍ إغلاق الجلسة..." if self.language == "ar" else "Session closed.",),
                "accent",
                should_exit=True,
            )

        # Shell selection commands (preserve current working directory).
        prev_cwd = engine.cwd
        if lower in {"powershell", "ps", "shell powershell"}:
            engine = RealTerminalEngine(RealTerminalEngine.SHELL_POWERSHELL)
            engine.cwd = prev_cwd
            self.real_engine = engine
            self._refresh_hint_and_prompt()
            return CommandResult(
                (f"Switched to PowerShell. Working dir: {engine.cwd}",), "accent"
            )
        if lower in {"cmd", "command prompt", "shell cmd"}:
            engine = RealTerminalEngine(RealTerminalEngine.SHELL_CMD)
            engine.cwd = prev_cwd
            self.real_engine = engine
            self._refresh_hint_and_prompt()
            return CommandResult(
                (f"Switched to CMD. Working dir: {engine.cwd}",), "accent"
            )
        if lower in {"python", "py", "shell python"}:
            engine = RealTerminalEngine(RealTerminalEngine.SHELL_PYTHON)
            engine.cwd = prev_cwd
            self.real_engine = engine
            self._refresh_hint_and_prompt()
            return CommandResult(
                (f"Switched to Python. Working dir: {engine.cwd}",), "accent"
            )

        # Launch a persistent interactive shell session inside ConPTY.
        if lower in {"interactive", "shell"}:
            self._start_real_worker(
                f"interactive:{engine.shell_type}",
                argv_override=engine.argv_for_interactive_shell(),
            )
            return CommandResult(
                (
                    f"[ جلسة تفاعلية حقيقية لـ {engine.shell_type} — اكتب أوامرك واضغط STOP للإنهاء ]"
                    if self.language == "ar"
                    else f"[ interactive {engine.shell_type} session started — press STOP to end ]",
                ),
                "accent",
            )

        # cd / chdir for real mode.
        if lower == "cd" or lower.startswith("cd "):
            target = raw_command[3:].strip() if lower.startswith("cd ") else ""
            return engine.change_directory(target)

        # Language-aware help.
        if lower in {"help", "?"}:
            if self.language == "ar":
                return CommandResult((
                    "أوامر ZMAX Terminal (جلسات ConPTY تفاعلية):",
                    "  powershell / ps   التبديل إلى طرفية PowerShell",
                    "  cmd               التبديل إلى طرفية CMD",
                    "  python / py       التبديل إلى مفسر Python",
                    "  interactive       بدء جلسة تفاعلية مستمرة (CMD / PowerShell / Python)",
                    "  codex             تشغيل Codex داخل الطرفية التفاعلية",
                    "  cd <path>         تغيير مجلد العمل الحالي",
                    "  /eof / /ctrlc     إنهاء الإدخال أو إرسال Ctrl+C للعملية الجارية",
                    "  clear             مسح الشاشة",
                    "  exit              إغلاق ZMAX",
                    "تنبيه: الأوامر الخطرة تتطلب تأكيدًا صريحًا قبل التنفيذ.",
                ), "accent")
            return CommandResult((
                "ZMAX Terminal commands (interactive ConPTY):",
                "  powershell / ps   switch to PowerShell",
                "  cmd               switch to CMD",
                "  python / py       switch to Python",
                "  interactive       start a persistent interactive shell session",
                "  codex             run Codex in an interactive TTY",
                "  cd <path>         change the working directory",
                "  /eof / /ctrlc     close stdin or send Ctrl+C to running process",
                "  clear             clear the screen",
                "  exit              close ZMAX",
                "Warning: dangerous commands require explicit confirmation before running.",
            ), "accent")

        # Keep the dangerous-command confirmation gate intact before spawning ConPTY.
        if engine._is_dangerous(raw_command):
            engine.require_confirmation(raw_command)
            if self.language == "ar":
                return CommandResult(
                    (
                        f"[ أمر خطر ] '{raw_command}' قد يغيّر أو يحذف ملفات حقيقية.",
                        "اكتب  نعم  أو  yes  للتأكيد والتنفيذ، أو اضغط إلغاء.",
                    ),
                    "danger_confirm",
                )
            return CommandResult(
                (
                    f"[ DANGEROUS ] '{raw_command}' can modify or delete real files.",
                    "Type  yes  to confirm and run it, or press Cancel.",
                ),
                "danger_confirm",
            )

        self._start_real_worker(raw_command)
        return CommandResult()

    def clear_screen(self) -> None:
        self.output.clear()
        self.command_input.setFocus()

    def reset_session(self) -> None:
        if self._is_worker_running():
            assert self._worker is not None
            self._worker.stop()
        prev_shell = self.real_engine.shell_type
        self.real_engine = RealTerminalEngine(prev_shell)
        self.output.clear()
        self.command_count_label.setText(self._command_count_text())
        self._refresh_hint_and_prompt()
        self.root_quote.setText(self._current_root_quote())
        self._sync_execution_controls()
        self._show_boot_message()
        self.command_input.setFocus()

    def closeEvent(self, event) -> None:
        if self._is_worker_running():
            assert self._worker is not None
            self._worker.stop()
        super().closeEvent(event)

    def _stylesheet(self) -> str:
        if self.language == "ar":
            base_font = "'Tahoma', 'Segoe UI', 'Arial', sans-serif"
        else:
            base_font = "'Cascadia Code', 'Consolas', 'Tahoma', 'Segoe UI', monospace"
        return """
        * { font-family: BASE_FONT; font-size: 10pt; }
        QMainWindow, QWidget { background: #070907; color: #cad8c4; }
        QFrame#Header, QFrame#Sidebar, QFrame#MainPanel { background: #0b0f0b; border: 1px solid #202b1d; border-radius: 12px; }
        QFrame#Header { border-color: #354b2a; }
        QLabel#Logo { color: #a8ff60; font-size: 20pt; font-weight: 900; letter-spacing: 3px; }
        QLabel#Tagline, QLabel#Muted, QLabel#SectionCaption { color: #788a70; }
        QLabel#Tagline { font-size: 8pt; letter-spacing: 1px; }
        QLabel#Status { color: #a8ff60; font-size: 9pt; font-weight: bold; }
        QLabel#SectionCaption { font-size: 8pt; font-weight: bold; letter-spacing: 1px; }
        QLabel#CharacterImage, QLabel#WelcomeImage { background: #060806; border: 1px solid #293925; border-radius: 8px; }
        QLabel#CharacterTitle { color: #b7ff7b; font-size: 11pt; font-weight: bold; letter-spacing: 2px; }
        QLabel#RootQuote { color: #ffbd69; font-size: 8pt; }
        QFrame#Card, QFrame#StatsCard, QFrame#GuideCard { background: #101610; border: 1px solid #293925; border-radius: 9px; }
        QLabel#StatLine { color: #a7b89f; font-size: 8pt; }
        QFrame#WelcomeCard { background: #111811; border: 1px solid #33492a; border-radius: 9px; }
        QLabel#WelcomeTitle { color: #b7ff7b; font-size: 14pt; font-weight: bold; }
        QLabel#WelcomeBlurb, QLabel#GuideDescription, QLabel#AboutDetails { color: #acb9a4; }
        QLabel#GuideCommand { color: #ffbd69; font-weight: bold; }
        QLabel#DirectoryBadge { color: #ffbd69; font-size: 8pt; }
        QLabel#TerminalTitle { color: #9eaf96; font-weight: bold; }
        QTextEdit#TerminalOutput { font-family: 'Consolas', 'Tahoma', 'Segoe UI', monospace; background: #050705; color: #c7d7bd; border: 1px solid #263222; border-radius: 8px; padding: 11px; selection-background-color: #315324; }
        QLabel#Prompt { color: #a8ff60; font-weight: bold; }
        QLineEdit#CommandInput { font-family: 'Consolas', 'Tahoma', 'Segoe UI', monospace; background: #080b08; color: #e5f4df; border: 1px solid #3a5130; border-radius: 7px; padding: 10px 12px; selection-background-color: #315324; }
        QLineEdit#CommandInput:focus { border-color: #a8ff60; }
        QPushButton { background: #131b12; color: #bed4b5; border: 1px solid #34462e; border-radius: 7px; padding: 7px 10px; font-weight: bold; }
        QPushButton:hover { color: #d9ffb8; border-color: #a8ff60; background: #1a2816; }
        QPushButton:checked { color: #10150e; background: #a8ff60; border-color: #a8ff60; }
        QPushButton#ResetButton { color: #ffbd69; border-color: #5a4630; }
        QPushButton#RunButton { color: #10150e; background: #a8ff60; border-color: #a8ff60; min-width: 90px; }
        QPushButton#RunButton:hover { background: #c0ff8d; }
        QPushButton#CancelButton { color: #ffb3b3; background: #261414; border-color: #6b3434; min-width: 78px; }
        QPushButton#CancelButton:hover:enabled { color: #ffffff; background: #5a2020; border-color: #ff6b6b; }
        QPushButton#CancelButton:disabled { color: #4d584b; background: #0e130e; border-color: #1f281d; }
        QPushButton#Quick_help, QPushButton#Quick_neofetch, QPushButton#Quick_fortune { text-align: left; }
        QScrollBar:vertical { background: #080b08; width: 10px; margin: 0; }
        QScrollBar::handle:vertical { background: #34462e; min-height: 24px; border-radius: 4px; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        """.replace("BASE_FONT", base_font)


def run_self_test() -> int:
    result = run_core_self_test()
    if result:
        return result
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtTest import QTest
    app = QApplication.instance() or QApplication(["ZMAX Terminal self-test"])
    window = ZmaxTerminalWindow()
    window.show()
    app.processEvents()
    assert window.windowTitle().startswith("ZMAX Terminal")
    assert window.output.isReadOnly()
    assert window.arabic_font_family
    arabic_font = QFont(window.arabic_font_family, 12)
    raw_font = QRawFont.fromFont(arabic_font)
    assert raw_font.supportsCharacter(ord("م"))
    assert QFontDatabase.WritingSystem.Arabic in QFontDatabase.writingSystems(window.arabic_font_family)
    layout = QTextLayout("مرحبا بالعالم", arabic_font)
    layout.beginLayout()
    line = layout.createLine()
    line.setLineWidth(500)
    layout.endLayout()
    glyphs = [glyph for run in layout.glyphRuns() for glyph in run.glyphIndexes()]
    assert glyphs and all(glyph != 0 for glyph in glyphs)

    assets_root = resource_path("assets")
    image_files = sorted(assets_root.rglob("*.jpeg"))
    assert len(image_files) >= 2
    for asset in image_files:
        relative = asset.relative_to(resource_path(".")).as_posix()
        assert not window._load_artwork(relative, 64, 64).isNull(), f"Failed asset: {relative}"

    assert window.page_stack.count() == 3
    assert window.page_stack.currentWidget() is window.pages["terminal"]
    QTest.mouseClick(window.nav_buttons["guide"], Qt.MouseButton.LeftButton)
    assert window.page_stack.currentWidget() is window.pages["guide"]
    assert window.guide_title.text() == "Command guide"
    QTest.mouseClick(window.nav_buttons["about"], Qt.MouseButton.LeftButton)
    assert window.page_stack.currentWidget() is window.pages["about"]
    QTest.mouseClick(window.nav_buttons["terminal"], Qt.MouseButton.LeftButton)
    assert window.page_stack.currentWidget() is window.pages["terminal"]

    QTest.mouseClick(window.quick_buttons["help"], Qt.MouseButton.LeftButton)
    assert "ZMAX Terminal commands" in window.output.toPlainText()
    window.command_input.setText("echo UI-OK")
    QTest.mouseClick(window.run_button, Qt.MouseButton.LeftButton)
    deadline = time.monotonic() + 8.0
    while window._worker is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)
    app.processEvents()
    assert "UI-OK" in window.output.toPlainText()
    assert window.command_count_label.text().endswith(str(window.real_engine.command_count))
    QTest.keyClick(window.command_input, Qt.Key.Key_Up)
    assert window.command_input.text() == "echo UI-OK"
    QTest.keyClick(window.command_input, Qt.Key.Key_Down)
    assert window.command_input.text() == ""
    window.command_input.setText("hel")
    QTest.keyClick(window.command_input, Qt.Key.Key_Tab)
    assert window.command_input.text() == "help"

    QTest.mouseClick(window.language_button, Qt.MouseButton.LeftButton)
    assert window.language == "ar"
    assert window.root_widget.layoutDirection() == Qt.LayoutDirection.RightToLeft
    assert window.nav_buttons["guide"].text() == "دليل الأوامر"
    QTest.mouseClick(window.nav_buttons["guide"], Qt.MouseButton.LeftButton)
    assert "اعرض قائمة الأوامر" in window.guide_items["help"][1].text()
    QTest.mouseClick(window.nav_buttons["about"], Qt.MouseButton.LeftButton)
    assert "طرفية ويندوز تفاعلية" in window.about_description.text()
    QTest.mouseClick(window.nav_buttons["terminal"], Qt.MouseButton.LeftButton)
    window.command_input.setText("echo مرحبا بالعالم")
    QTest.mouseClick(window.run_button, Qt.MouseButton.LeftButton)
    deadline = time.monotonic() + 8.0
    while window._worker is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)
    app.processEvents()
    assert "مرحبا بالعالم" in window.output.toPlainText()
    window.command_input.setText("help")
    QTest.mouseClick(window.run_button, Qt.MouseButton.LeftButton)
    assert "أوامر ZMAX Terminal" in window.output.toPlainText()

    # Header shell switcher: PowerShell <-> CMD (no simulated mode).
    assert window.real_engine.shell_type == RealTerminalEngine.SHELL_POWERSHELL
    QTest.mouseClick(window.mode_buttons[RealTerminalEngine.SHELL_CMD], Qt.MouseButton.LeftButton)
    assert window.real_engine.shell_type == RealTerminalEngine.SHELL_CMD
    # Dangerous command confirmation gate must block and allow Cancel.
    window.run_command("rm -rf some_nonexistent_dir_zmax_test")
    assert window.real_engine.is_awaiting_confirmation()
    assert window.cancel_button.isEnabled()
    QTest.mouseClick(window.cancel_button, Qt.MouseButton.LeftButton)
    assert not window.real_engine.is_awaiting_confirmation()
    QTest.mouseClick(window.mode_buttons[RealTerminalEngine.SHELL_POWERSHELL], Qt.MouseButton.LeftButton)
    assert window.real_engine.shell_type == RealTerminalEngine.SHELL_POWERSHELL

    QTest.mouseClick(window.language_button, Qt.MouseButton.LeftButton)
    assert window.language == "en"
    QTest.mouseClick(window.reset_button, Qt.MouseButton.LeftButton)
    assert window.real_engine.command_count == 0
    assert "commands issued" in window.command_count_label.text()
    window.command_input.setText("clear")
    QTest.mouseClick(window.run_button, Qt.MouseButton.LeftButton)
    assert not window.output.toPlainText()
    window.command_input.setText("echo clear-shortcut")
    QTest.mouseClick(window.run_button, Qt.MouseButton.LeftButton)
    deadline = time.monotonic() + 8.0
    while window._worker is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.02)
    app.processEvents()
    QTest.keyClick(window.command_input, Qt.Key.Key_L, Qt.KeyboardModifier.ControlModifier)
    assert not window.output.toPlainText()
    window.close()
    app.quit()
    print(f"ZMAX UI self-test passed: three pages, all buttons, keyboard, Arabic shaping ({window.arabic_font_family}), and {len(image_files)} assets.")
    return 0

def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print(f"ZMAX Terminal {APP_VERSION}")
        return 0
    if "--self-test" in args:
        return run_self_test()
    if "--help" in args or "-h" in args:
        print("ZMAX Terminal — Windows interactive terminal\nUsage: python zmax_terminal.py [--version | --self-test]")
        return 0
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("ZMAX Terminal")
    window = ZmaxTerminalWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())