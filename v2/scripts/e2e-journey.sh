#!/usr/bin/env bash
# The real-binary journey is scripts/e2e_journey.py (X13, docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md §5.3); this wrapper is deleted after X11.
exec python3 "$(dirname "$0")/e2e_journey.py" "$@"
