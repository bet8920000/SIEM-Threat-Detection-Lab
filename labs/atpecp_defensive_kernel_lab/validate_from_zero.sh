#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Refusing to run validation as root; use a normal Kali user." >&2
  exit 2
fi

mkdir -p evidence
exec > >(tee evidence/terminal-validation.txt) 2>&1
rm -rf __pycache__ tests/__pycache__ validation/__pycache__
python3 --version
python3 -m py_compile shield.py benchmark.py validation/*.py integrations/splunk/hec_sender.py
python3 -m unittest discover -s tests -v
python3 validation/detection_validation.py > /tmp/atpecp-detection-validation.json
python3 validation/load_validation.py > /tmp/atpecp-load-validation.json
python3 validation/contamination_validation.py > /tmp/atpecp-contamination-validation.json
python3 validation/run_validation.py
python3 integrations/splunk/hec_sender.py evidence/validation_report.json > evidence/splunk-hec-dry-run.json
printf '\nValidation complete. Evidence written under %s/evidence\n' "$ROOT"
