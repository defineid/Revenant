#!/usr/bin/env bash
#
# CVE-2026-74943 · launcher for the RasterImage OnSurfaceDiscarded UAF race driver.
#
# Starts a LOCAL vulnerable ASAN Firefox build against a throwaway profile with
# trigger.html loaded, and configures ASAN so the intermittent use-after-free
# surfaces as a clean heap-use-after-free report instead of an occasional silent
# crash.
#
# This only makes sense against a VULNERABLE build (Firefox before 154 / ESR
# before 140.14) built with AddressSanitizer, for example an official Nightly
# asan build or a local --enable-address-sanitizer build. A current, patched, or
# non-ASAN build will NOT reproduce the defect and will NOT emit an ASAN report.
#
# Usage:
#   FIREFOX=/path/to/asan/firefox ./run-asan.sh
#
# The race is probabilistic. Leave it running and watch the terminal / the ASAN
# log for a heap-use-after-free whose READ frame is inside
# RasterImage::OnSurfaceDiscardedInternal and whose freed frame is in
# RasterImage::Release teardown.

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
TRIGGER="${HERE}/trigger.html"

if [ -z "${FIREFOX:-}" ]; then
  echo "error: set FIREFOX to a local vulnerable ASAN Firefox binary." >&2
  echo "       example: FIREFOX=/opt/firefox-asan/firefox ./run-asan.sh" >&2
  echo "       vulnerable builds: Firefox < 154 or ESR < 140.14, built with ASAN." >&2
  exit 1
fi

if [ ! -x "${FIREFOX}" ]; then
  echo "error: FIREFOX=${FIREFOX} is not an executable file." >&2
  exit 1
fi

if [ ! -f "${TRIGGER}" ]; then
  echo "error: trigger.html not found next to this script (${TRIGGER})." >&2
  exit 1
fi

PROFILE="$(mktemp -d)"
LOG="${HERE}/asan-$(basename "${FIREFOX}").log"

# halt_on_error=0 keeps the browser alive after the first report so the run can
# accumulate more evidence; abort_on_error=1 makes each report a hard stop in the
# log; detect_stack_use_after_return catches a wider class of lifetime bugs.
export ASAN_OPTIONS="abort_on_error=1:halt_on_error=0:detect_stack_use_after_return=1:log_path=${LOG}"

echo "[*] firefox : ${FIREFOX}"
echo "[*] trigger : ${TRIGGER}"
echo "[*] profile : ${PROFILE} (throwaway)"
echo "[*] asan log: ${LOG}.<pid>"
echo "[*] launching. Click 'Start race driver' and leave it running."

"${FIREFOX}" --new-instance --no-remote --profile "${PROFILE}" "file://${TRIGGER}"

echo "[*] browser exited. Inspect ${LOG}.* for heap-use-after-free."
grep -l "heap-use-after-free" "${LOG}".* 2>/dev/null && echo "[+] a heap-use-after-free was recorded above." || echo "[*] no heap-use-after-free recorded (expected on a patched or non-ASAN build)."

rm -rf "${PROFILE}"
