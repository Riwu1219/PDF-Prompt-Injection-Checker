#!/bin/sh
# PDF Injection Checker launcher for macOS / Linux.
# Usage:  sh check_pdfs.sh               (checks every PDF in this folder)
#         sh check_pdfs.sh file.pdf      (checks one file)
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then
    exec python3 scripts/main.py "$@"
elif command -v python >/dev/null 2>&1; then
    exec python scripts/main.py "$@"
else
    echo "Python 3 was not found. Install Python 3 (or use Windows exe)."
    exit 2
fi
