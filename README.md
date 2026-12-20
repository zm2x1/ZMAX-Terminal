[README.md](https://github.com/user-attachments/files/36619500/README.md)
# ZMAX Terminal

<div align="center">
  <img src="character.jpeg" alt="ZMAX Terminal artwork — a monochrome anime character" width="200">

  **A bilingual terminal with a dark aesthetic and a real Windows console.**

  Developed by **Eyad Alaa**

  ![Version](https://img.shields.io/badge/version-2.0.0-242424?style=for-the-badge)
  ![Windows](https://img.shields.io/badge/platform-Windows-333333?style=for-the-badge&logo=windows&logoColor=white)
  ![Python](https://img.shields.io/badge/built%20with-Python-444444?style=for-the-badge&logo=python&logoColor=white)
  ![PySide6](https://img.shields.io/badge/UI-PySide6-555555?style=for-the-badge&logo=qt&logoColor=white)
  ![ConPTY](https://img.shields.io/badge/terminal-Windows%20ConPTY-333333?style=for-the-badge)
  ![Languages](https://img.shields.io/badge/languages-Arabic%20%7C%20English-444444?style=for-the-badge)
  ![UTF-8](https://img.shields.io/badge/text-UTF--8%20%26%20RTL-555555?style=for-the-badge)
</div>

An interactive, bilingual (Arabic & English) Windows desktop terminal built with **PySide6** and native **Windows ConPTY** (`CreatePseudoConsole`), supporting **PowerShell**, **CMD**, and **Python** with live streaming I/O, UTF-8 Arabic rendering, and interactive CLI tools such as **OpenAI Codex**.

## Features

- **True Interactive ConPTY Sessions**: Runs real Windows pseudo-console sessions so interactive CLIs (such as `codex`, Python `input()`, and PowerShell prompts) see a real TTY (`isatty() == True`).
- **PowerShell, CMD & Python Support**: Switch between `PowerShell` and `CMD` directly from the header, or switch to `Python` via command, while preserving your working directory.
- **Persistent Interactive Shells**: Run `interactive` to start a persistent `PowerShell`, `CMD`, or `Python` session inside ZMAX.
- **Live Streaming Input & Output**: Non-blocking background worker with thread-safe Qt signals keeps the UI responsive during long-running commands.
- **Arabic & RTL Support**: Full UTF-8 input/output across PowerShell, CMD (`chcp 65001`), and Python (`-u`), plus Arabic RTL interface switching and proper font shaping.
- **Safety Confirmation Gate**: Destructive commands require explicit confirmation (`yes` / `نعم`) before execution, with clear **Run / Send / Confirm** and **Cancel / Stop** controls.
- **Process Tree Cleanup**: Uses a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) to cleanly terminate child processes when stopping a command or closing the window.
- **Built-in ANSI Stream Cleaner**: Cleans VT/ANSI sequences and responds to DSR cursor-position queries (`\x1b[6n`) so interactive tools do not hang.

## Running

### Standalone Executable
Run `release\ZMAX-Terminal.exe`.

### From Source
```powershell
python -m pip install -r requirements.txt
python zmax_terminal.py
```

Or double-click `run_zmax.bat`.

## Artwork

<div align="center">
  <img src="welcome.jpeg" alt="Monochrome welcome artwork of a character wearing headphones" width="200">
</div>

## Usage

- `help` — Show available commands
- `powershell` / `ps` — Switch to PowerShell
- `cmd` — Switch to CMD
- `python` / `py` — Switch to Python
- `interactive` — Start a persistent interactive shell session
- `codex` — Run Codex CLI (use `codex` in CMD, or `codex.cmd` in PowerShell if script execution policy blocks `.ps1`)
- `cd <path>` — Change working directory
- `/eof` — Close stdin for the running process
- `/ctrlc` — Send Ctrl+C to the running process
- `clear` (or `Ctrl+L`) — Clear the terminal output
- `exit` — Close ZMAX Terminal

## Testing & Building

```powershell
python zmax_terminal.py --self-test
.\build.ps1
```

## Project Structure

- `zmax_terminal.py` — Main PySide6 UI, real command engine, ANSI cleaner, and ConPTY worker.
- `windows_process.py` — Native 64-bit safe Windows ConPTY & Job Object implementation using `ctypes`.
- `assets/` — Application artwork and icons.
- `build.ps1` / `build_zmax.bat` / `build/ZMAX-Terminal.spec` — PyInstaller packaging scripts.
- `run_zmax.bat` — Quick source launcher.
- `requirements.txt` — Python dependencies.

---

# ZMAX Terminal (العربية)

طرفية سطح مكتب تفاعلية لنظام Windows مبنية باستخدام **PySide6** وواجهة **Windows ConPTY** (`CreatePseudoConsole`)، تدعم **PowerShell** و**CMD** و**Python** مع إدخال وإخراج حي في الوقت الفعلي، ودعم كامل للغة العربية (UTF-8 وRTL)، وتشغيل الأدوات التفاعلية مثل **OpenAI Codex**.

## أبرز المميزات

- جلسات **ConPTY** تفاعلية حقيقية تمنع خطأ `Error: stdin is not a terminal`.
- دعم **PowerShell** و**CMD** و**Python** مع التبديل السريع من الشريط العلوي والحفاظ على مجلد العمل.
- دعم الجلسات التفاعلية المستمرة عبر الأمر `interactive`.
- تشغيل الأوامر طويلة المدة في الخلفية دون تجميد الواجهة، مع أزرار واضحة للتشغيل/الإرسال والإلغاء/الإيقاف.
- نظام تأكيد للأوامر الخطرة قبل التنفيذ (`yes` أو `نعم`).
- إنهاء كامل لشجرة العمليات الفرعية عند إيقاف الأمر أو إغلاق النافذة.
- دعم اللغة العربية واتجاه RTL وتشكيل الحروف وترميز UTF-8.
