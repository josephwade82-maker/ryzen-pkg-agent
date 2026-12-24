#!/usr/bin/env bash
# Run local checks before using ryzen_pkg_agent.py.
# Usage: ./pre-use-check.sh [--setup]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: ./pre-use-check.sh [--setup]

Run the same checks as the CI "checks" job:
  1. unit tests (unittest discover)
  2. offline pipeline check (check_pipeline.py)
  3. packaging tool self-check (check_packaging_tools.py)

Options:
  --setup   also run the real Docker and chroot setup checks
            (check_setup_real.py); needs Docker, network access, and
            root or working user namespaces
  -h, --help      show this help
EOF
}

run_setup=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --setup)
      run_setup=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "pre-use-check.sh: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$run_setup" -eq 1 ] && ! command -v docker >/dev/null 2>&1; then
  echo "pre-use-check.sh: --setup needs Docker" >&2
  exit 2
fi

export PYTHONDONTWRITEBYTECODE=1
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/ryzen-pre-use-check.XXXXXX")"
trap 'rm -rf -- "$work_dir"' EXIT
echo "pre-use-check work directory: $work_dir"

echo "==> Unit tests"
PYTHONWARNINGS=error python3 -m unittest discover -s . -p 'test_*.py'

echo "==> Offline pipeline check"
python3 check_pipeline.py --work-dir "$work_dir/pipeline" --arch native

echo "==> Packaging tool self-check"
python3 check_packaging_tools.py --work-dir "$work_dir/packaging-tools"

if [ "$run_setup" -eq 1 ]; then
  echo "==> Real Docker and chroot setup checks"
  python3 check_setup_real.py --tag ryzen-agent:local-check
fi

echo "PASS: pre-use checks passed"
