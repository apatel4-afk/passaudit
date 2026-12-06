# passaudit

An offline desktop password strength and entropy analyzer built with Python's standard library (`tkinter`, `secrets`, `math`, `re`). No third-party packages, no network calls, and nothing leaves your machine.

![passaudit main view](screenshots/ss1.png)

## Why I built this

Basic password meters only check whether you included uppercase letters, numbers, and symbols—so something like `Tr0ub4dor&3_2025` looks fine on paper even though cracking tools check capitalized words with trailing years first. `passaudit` combines theoretical pool entropy, Shannon randomness, and pattern penalties to estimate realistic offline GPU vs. rate-limited online crack times.

## What it checks

- **Pool entropy (`L * log2(N)`)** across lowercase, uppercase, digits, and printable symbols.
- **Shannon entropy (`-sum(p * log2(p))`)** to catch low-variety secrets like repeated characters.
- **Pattern & mask penalties** (`PWD-000` to `PWD-007`):
  - Empty or short length (`< 8`, `< 12` chars)
  - Single character class only
  - Repeated consecutive characters (`aaa`, `111`)
  - Common dictionary words and keyboard walks (`password`, `qwerty`, `1234`)
  - Trailing 4-digit year suffixes (`2025`)
  - Capitalized-word + short suffix shapes (`?u?l?l...?d?s`)
- **Crack-time estimates** for an offline GPU rig (`10^10` guesses/s) and a rate-limited online endpoint (`100` guesses/s).
- **CSPRNG generator** using Python's `secrets` module (`symbols`, `alphanum`, `diceware` passphrases, and `hex256`), plus JSON and Markdown report export.

## Screenshots

| Common Breach (`password123`) | Pattern Trace & Generator |
| --- | --- |
| ![breach check](screenshots/ss2.png) | ![generator and scoring](screenshots/ss3.png) |

## Files

```text
passaudit.py   # tkinter UI, plots, exports
engine.py      # entropy math, pattern rules, secrets generator
charts.py      # custom tk.Canvas gauge, radar, diagnostics ring
launch.bat     # quick Windows launcher
screenshots/   # UI screenshots
```

## Run locally

Requires Python 3.9+ with Tkinter (included in standard Windows/macOS Python installers).

```bash
py -3.9 passaudit.py
```

Or on Linux/macOS:

```bash
python3 passaudit.py
```

On Windows, you can also double-click `launch.bat`.
