#!/usr/bin/env python3
"""Set the already-integrated AI SRE Agent approval mode in the local .env file."""
from __future__ import annotations

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = ROOT / ".env"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Configure the AI SRE Agent's exact-PR-SHA approval policy."
    )
    parser.add_argument("mode", choices=("solo", "dual"))
    args = parser.parse_args()

    if not ENV_FILE.exists():
        raise SystemExit(".env not found. Copy .env.example to .env first.")

    lines = ENV_FILE.read_text().splitlines()
    output = []
    replaced = False
    for line in lines:
        if line.strip().startswith("APPROVAL_MODE="):
            if not replaced:
                output.append(f"APPROVAL_MODE={args.mode}")
                replaced = True
        else:
            output.append(line)
    if not replaced:
        if output and output[-1].strip():
            output.append("")
        output.append(f"APPROVAL_MODE={args.mode}")

    ENV_FILE.write_text("\n".join(output).rstrip() + "\n")
    print(f"APPROVAL_MODE={args.mode} written to .env")
    print("Dashboard approval remains required for the exact current PR head SHA.")
    if args.mode == "dual":
        print("Dual mode additionally requires an independent current-SHA GitHub approval.")
    else:
        print("Solo mode does not claim an independent GitHub review.")


if __name__ == "__main__":
    main()
