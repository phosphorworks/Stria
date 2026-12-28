#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

# Reproducible Linux x86-64 benchmark comparing Stria native x86-64, Stria C11, and reference C11 (-O3).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

STRIA_BIN="${STRIA_BIN:-${REPO_ROOT}/build/stria}"
CC_BIN="${CC:-gcc}"
COUNT="${COUNT:-4000}"
STEPS="${STEPS:-400}"
SEED="${SEED:-42}"
WIDTH="${WIDTH:-800}"
HEIGHT="${HEIGHT:-600}"

if [[ ! -x "${STRIA_BIN}" ]]; then
    echo "error: stria binary not found at ${STRIA_BIN}. Build Stria or set STRIA_BIN." >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

HAS_GNU_TIME=0
if [[ -x /usr/bin/time ]] && /usr/bin/time -v -o /dev/null true >/dev/null 2>&1; then
    HAS_GNU_TIME=1
fi

NATIVE_EXE="${WORK_DIR}/boids_stria_native"
STRIA_C="${WORK_DIR}/boids_stria.c"
STRIA_C_EXE="${WORK_DIR}/boids_stria_c11"
REF_C_EXE="${WORK_DIR}/boids_ref_c11"

"${STRIA_BIN}" build-native "${SCRIPT_DIR}/native_main.stria" -o "${NATIVE_EXE}"
"${STRIA_BIN}" emit-c "${SCRIPT_DIR}/native_main.stria" -o "${STRIA_C}"
"${CC_BIN}" -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror -pthread "${STRIA_C}" -o "${STRIA_C_EXE}" -lm
"${CC_BIN}" -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror "${SCRIPT_DIR}/bench_c.c" -o "${REF_C_EXE}" -lm

extract_field() {
    local line="$1"
    local key="$2"
    printf '%s\n' "${line}" | sed -n "s/.*${key}=\\([^ ]*\\).*/\\1/p"
}

run_one() {
    local label="$1"
    local exe="$2"
    local size_bytes
    size_bytes="$(wc -c < "${exe}" | tr -d ' ')"
    local size_kib=$(( (size_bytes + 1023) / 1024 ))

    local rss_kib="n/a"
    local out
    if [[ "${HAS_GNU_TIME}" -eq 1 ]]; then
        local time_log="${WORK_DIR}/time_${label}.log"
        out="$(/usr/bin/time -v -o "${time_log}" "${exe}" \
            --count "${COUNT}" --steps "${STEPS}" --seed "${SEED}" \
            --width "${WIDTH}" --height "${HEIGHT}")"
        rss_kib="$(awk '/Maximum resident set size/ { print $NF }' "${time_log}")"
    else
        out="$("${exe}" \
            --count "${COUNT}" --steps "${STEPS}" --seed "${SEED}" \
            --width "${WIDTH}" --height "${HEIGHT}")"
    fi

    local checksum elapsed_ms ups
    checksum="$(extract_field "${out}" "checksum")"
    elapsed_ms="$(extract_field "${out}" "elapsed_ms")"
    ups="$(extract_field "${out}" "updates_per_sec")"
    printf '%-18s %12s %14s %10s %10s %s\n' \
        "${label}" "${elapsed_ms}" "${ups}" "${size_kib}" "${rss_kib}" "${checksum}"
    LAST_CHECKSUM="${checksum}"
}

printf 'Boids benchmark: count=%s steps=%s seed=%s world=%sx%s cc=%s\n\n' \
    "${COUNT}" "${STEPS}" "${SEED}" "${WIDTH}" "${HEIGHT}" "${CC_BIN}"
printf '%-18s %12s %14s %10s %10s %s\n' \
    "Target" "Elapsed(ms)" "Updates/sec" "Size(KiB)" "RSS(KiB)" "Checksum"
printf '%-18s %12s %14s %10s %10s %s\n' \
    "------------------" "------------" "--------------" "----------" "----------" "--------------------"

run_one "stria-native-x64" "${NATIVE_EXE}"
CK_NATIVE="${LAST_CHECKSUM}"
run_one "stria-c11-o3" "${STRIA_C_EXE}"
CK_STRIA_C="${LAST_CHECKSUM}"
run_one "ref-c11-o3" "${REF_C_EXE}"
CK_REF_C="${LAST_CHECKSUM}"

if [[ -z "${CK_NATIVE}" || "${CK_NATIVE}" != "${CK_STRIA_C}" || "${CK_NATIVE}" != "${CK_REF_C}" ]]; then
    echo "error: checksum mismatch across targets (${CK_NATIVE} vs ${CK_STRIA_C} vs ${CK_REF_C})" >&2
    exit 1
fi
echo
echo "Checksum parity verified: ${CK_NATIVE}"
