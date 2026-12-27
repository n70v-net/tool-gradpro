#!/usr/bin/env bash
# Builds release/FareeqFahs-Setup.exe on Linux: Go window, the official CPython from nuget.org, NSIS installer.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"; OUT="${OUT:-$ROOT/dist}"; PY=3.13.17
T="$(mktemp -d)"; S="$T/stage"; mkdir -p "$S" "$OUT"
(cd "$ROOT/launcher" && go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64 \
  && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-H windowsgui -s -w" -o "$S/FareeqFahs.exe" .)
rm -f "$ROOT"/launcher/*.syso
curl -sSfL -o "$T/py.nupkg" "https://api.nuget.org/v3-flatcontainer/python/$PY/python.$PY.nupkg"
PYTHON="$(command -v python || command -v python3)"  # Git Bash on Windows has no unzip
P1="$T/py.nupkg"; P2="$T/py"; if command -v cygpath >/dev/null; then P1="$(cygpath -w "$P1")"; P2="$(cygpath -w "$P2")"; fi
"$PYTHON" -I -m zipfile -e "$P1" "$P2"
mv "$T/py/tools" "$S/runtime"
rm -rf "$S"/runtime/{include,libs,Tools,Scripts} "$S"/runtime/Lib/{test,idlelib,tkinter,turtledemo,ensurepip,venv,site-packages,pydoc_data,unittest}
find "$S/runtime" -name __pycache__ -exec rm -rf {} +
cp -r "$ROOT/app" "$S/app"; find "$S/app" -name __pycache__ -exec rm -rf {} +
OUTFILE="$OUT/FareeqFahs-Setup.exe"; STAGE="$S"; NSI="$ROOT/installer.nsi"
MAKENSIS="$(command -v makensis || echo '/c/Program Files (x86)/NSIS/makensis.exe')"
if command -v cygpath >/dev/null; then OUTFILE="$(cygpath -w "$OUTFILE")"; STAGE="$(cygpath -w "$S")"; NSI="$(cygpath -w "$NSI")"; export MSYS_NO_PATHCONV=1; SEP='\'; else SEP=/; fi
(cd "$ROOT" && "$MAKENSIS" -V2 -INPUTCHARSET UTF8 "-DSTAGE=$STAGE" "-DOUT=$OUTFILE" "-DSEP=$SEP" "$NSI")
ls -la "$OUT/FareeqFahs-Setup.exe"; sha256sum "$OUT/FareeqFahs-Setup.exe"
echo "stage kept in $S"
