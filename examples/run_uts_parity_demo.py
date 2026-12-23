#!/usr/bin/env python3
"""Self-contained offline demo for `aar2uts uts-parity` (v0.5.0-preview.1).

Executes the real `python -B -m aar2uts uts-parity` CLI against the bundled
purely synthetic dual-platform uni-app x UTS plugin fixtures across:
  1. `examples/uts-dual-drift` (--require-harmony --out <new-dir>) -> FAIL (exit 1)
     triggering UP101, UP102, UP201, UP202, UP301, UP302 and emitting JSON/MD/HTML reports
  2. `examples/uts-dual-clean` (--require-harmony) -> PASS (exit 0)
  3. Create-only overwrite refusal on existing `--out` -> UNABLE (exit 2, E_OUTPUT_EXISTS)

Zero third-party dependencies, zero network access, zero real host paths emitted.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aar2uts import __version__
from aar2uts.harmony_audit import redact_text


def _run_parity_cli(args: list[str], tmp_root: Path) -> tuple[int, str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing}" if existing else str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", "uts-parity", *args],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
    )

    def _clean(text: str) -> str:
        out = redact_text(text)
        candidates = {
            str(tmp_root),
            tmp_root.as_posix(),
            str(tmp_root).replace("\\", "\\\\"),
            redact_text(str(tmp_root)),
            redact_text(tmp_root.as_posix()),
            redact_text(str(tmp_root)).replace("\\", "\\\\"),
        }
        for needle in sorted(candidates, key=len, reverse=True):
            if needle:
                out = out.replace(needle, "<DEMO_TMP>")
        out = out.replace("<DEMO_TMP>\\\\", "<DEMO_TMP>/").replace("<DEMO_TMP>\\", "<DEMO_TMP>/")
        return redact_text(out).strip()

    return proc.returncode, _clean(proc.stdout), _clean(proc.stderr)


def run_demo() -> str:
    drift_dir = ROOT / "examples" / "uts-dual-drift"
    clean_dir = ROOT / "examples" / "uts-dual-clean"
    sections: list[str] = []

    with tempfile.TemporaryDirectory(prefix="aar2uts-parity-demo-") as tmp:
        root = Path(tmp)
        out_dir = root / "parity-report-out"

        # --- Scenario 1: Dual-platform drift fixture (FAIL -> exit 1) ---
        code1, out1, err1 = _run_parity_cli(
            [
                str(drift_dir),
                "--require-harmony",
                "--out",
                str(out_dir),
                "--format",
                "text",
            ],
            root,
        )
        assert code1 == 1 and not err1, (code1, out1, err1)
        for rule in ("UP101", "UP102", "UP201", "UP202", "UP301", "UP302"):
            assert f"[{rule}]" in out1, f"Missing expected finding [{rule}] in demo output:\n{out1}"
        assert (out_dir / "uts-parity-report.json").is_file()
        assert (out_dir / "uts-parity-report.md").is_file()
        assert (out_dir / "uts-parity-report.html").is_file()
        sections.append(
            "$ python -m aar2uts uts-parity examples/uts-dual-drift \\\n"
            "    --require-harmony --out parity-report-out --format text\n"
            f"{out1}\n"
            f"[exit_code={code1}]"
        )

        # --- Scenario 2: Dual-platform clean fixture (PASS -> exit 0) ---
        code2, out2, err2 = _run_parity_cli(
            [str(clean_dir), "--require-harmony", "--format", "text"],
            root,
        )
        assert code2 == 0 and not err2, (code2, out2, err2)
        sections.append(
            "$ python -m aar2uts uts-parity examples/uts-dual-clean --require-harmony\n"
            f"{out2}\n"
            f"[exit_code={code2}]"
        )

        # --- Scenario 3: Create-only overwrite refusal (UNABLE -> exit 2) ---
        code3, out3, err3 = _run_parity_cli(
            [str(drift_dir), "--out", str(out_dir)],
            root,
        )
        assert code3 == 2 and not out3 and "E_OUTPUT_EXISTS" in err3, (code3, out3, err3)
        sections.append(
            "$ python -m aar2uts uts-parity examples/uts-dual-drift --out parity-report-out\n"
            f"{err3}\n"
            f"[exit_code={code3}]"
        )

    header = (
        f"# aar2uts v{__version__} — Offline Dual-Platform UTS Parity Gate Demo Transcript\n"
        "# Generated verbatim from purely synthetic offline fixtures (examples/uts-dual-drift & examples/uts-dual-clean).\n"
    )
    return header + "\n" + ("\n\n" + "=" * 78 + "\n\n").join(sections) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline aar2uts uts-parity synthetic demo.")
    parser.add_argument(
        "--write-transcript",
        default=None,
        help="Optional path to write the verbatim redacted transcript.",
    )
    args = parser.parse_args(argv)
    transcript = run_demo()
    if args.write_transcript:
        out_path = Path(args.write_transcript)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(transcript, encoding="utf-8", newline="\n")
    print(transcript, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
