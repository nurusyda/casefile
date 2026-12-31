#!/usr/bin/env bash
# vm_intake.sh — turn a test VM's disk and memory into a case for a blind run.
#
# Usage:
#   bash scripts/vm_intake.sh <disk.vdi|.vmdk|.vhd> <memory.elf> <CASE_NAME>
#
# The VM must be shut down, with no snapshots. Run this in a normal terminal:
# mounting the disk asks for your password. See docs/vm_test.md.
set -euo pipefail

[ "$#" -eq 3 ] || { sed -n '2,8p' "$0"; exit 1; }
DISK="$1"; MEMORY="$2"; NAME="$3"
[[ "${NAME}" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "ERROR: case name: letters, digits, - and _ only"; exit 1; }
[ -f "${DISK}" ]   || { echo "ERROR: disk not found: ${DISK}"; exit 1; }
[ -f "${MEMORY}" ] || { echo "ERROR: memory dump not found: ${MEMORY}"; exit 1; }
CASE_DIR="${HOME}/cases/${NAME}"
WORK="${HOME}/vmtest/${NAME}"
[ ! -e "${CASE_DIR}" ] || { echo "ERROR: ${CASE_DIR} already exists. Use a new case name."; exit 1; }
command -v qemu-img >/dev/null || { echo "ERROR: qemu-img is not installed"; exit 1; }

mkdir -p "${WORK}"
echo "[*] Copying the disk into a raw image (several minutes)..."
qemu-img convert -p -O raw "${DISK}" "${WORK}/disk.raw"

CASEFILE_BLIND=1 bash "$(dirname "$0")/ingest.sh" "${WORK}/disk.raw" "${NAME}"

# A memory image directly inside the case folder is found automatically.
cp "${MEMORY}" "${CASE_DIR}/memory.raw"
(cd "${CASE_DIR}" && sha256sum memory.raw > memory.sha256)

echo
echo "=== Check before you run the investigation ==="
for f in MFT SYSTEM SOFTWARE Amcache.hve; do
    [ -s "${CASE_DIR}/analysis/${f}" ] && echo "  ok      ${f}" || echo "  MISSING ${f}"
done
echo "  event logs:   $(find "${CASE_DIR}/analysis/evtx" -name '*.evtx' | wc -l)"
echo "  task files:   $(find "${CASE_DIR}/analysis/Tasks" -type f 2>/dev/null | wc -l)"
echo "[*] Reading the memory dump (the first time downloads Windows symbols)..."
if timeout 1800 /usr/local/bin/vol -f "${CASE_DIR}/memory.raw" windows.info >/dev/null 2>&1; then
    echo "  ok      memory"
else
    echo "  MISSING memory: Volatility could not read it"
fi
echo
echo "Next:  CASEFILE_BLIND=1 bash ralph.sh ${CASE_DIR}"
echo "The raw disk copy is in ${WORK}; you may delete it after the test."
