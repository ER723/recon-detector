.PHONY: install test lint typecheck security check lock fuzz

install:
	pip install --require-hashes -r requirements.txt -r requirements-dev.txt --break-system-packages

lock:
	pip install uv --break-system-packages -q
	{ echo "# Hash-pinned for OpenSSF Scorecard's Pinned-Dependencies check (a bare"; \
	  echo "# version pin like scapy==2.7.0 is not enough - it wants every package"; \
	  echo "# hash-verified, so a compromised/yanked-and-reuploaded artifact can't"; \
	  echo "# silently swap in). Generated from requirements.in - do not hand-edit."; \
	  echo "# Regenerate with: make lock"; \
	  uv pip compile requirements.in --generate-hashes --python-version 3.8 --no-header; } > requirements.txt
	{ echo "# Hash-pinned dev/CI tooling (pytest, ruff, mypy, etc.) - same reasoning"; \
	  echo "# as requirements.txt. Generated from requirements-dev.in - do not hand-edit."; \
	  echo "# Regenerate with: make lock"; \
	  uv pip compile requirements-dev.in --generate-hashes --python-version 3.11 --no-header; } > requirements-dev.txt
	{ echo "# Hash-pinned fuzzing dependency. Requires Python 3.12+ (atheris has no"; \
	  echo "# wheels for 3.11 or earlier) and Linux (no Windows/macOS wheels) - see"; \
	  echo "# https://github.com/google/atheris#supported-platforms. Not needed for"; \
	  echo "# normal install/dev - only for running fuzz/fuzz_config.py."; \
	  echo "# Generated from requirements-fuzz.in - do not hand-edit."; \
	  echo "# Regenerate with: make lock"; \
	  uv pip compile requirements-fuzz.in --generate-hashes --python-version 3.12 --no-header; } > requirements-fuzz.txt
	{ echo "# Hash-pinned Semgrep for .github/workflows/semgrep.yml. Generated from"; \
	  echo "# requirements-semgrep.in - do not hand-edit. Regenerate with: make lock"; \
	  echo "# Semgrep pins mcp==1.29.0 and wcmatch~=8.3, both of which have known CVEs."; \
	  echo "# requirements-semgrep-overrides.txt forces the fixed versions, so this file"; \
	  echo "# MUST be installed with --no-deps (the workflow does). Remove the overrides"; \
	  echo "# once a Semgrep release ships with fixed pins."; \
	  uv pip compile requirements-semgrep.in --generate-hashes --python-version 3.12 --override requirements-semgrep-overrides.txt --no-header; } > requirements-semgrep.txt

test:
	python3 -m pytest

lint:
	ruff check .

typecheck:
	mypy recon_detector.py

# Bandit: static analysis for common Python security mistakes.
security:
	bandit -q -r recon_detector.py fuzz

# Runs everything CI runs, in the same order, so you can check before pushing.
check: lint typecheck security test

# Requires requirements-fuzz.txt (Python 3.12+, Linux only - see that file's
# header). Runs until Ctrl+C; pass e.g. `-max_total_time=60` via FLAGS for a
# bounded run: make fuzz FLAGS="-max_total_time=60"
fuzz:
	pip install --require-hashes -r requirements-fuzz.txt --break-system-packages
	python3 fuzz/fuzz_config.py $(FLAGS)
