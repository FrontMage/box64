#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/out}"
I686_CC="${I686_W64_GCC:-i686-w64-mingw32-gcc}"
X86_64_CC="${X86_64_W64_GCC:-x86_64-w64-mingw32-gcc}"

mkdir -p "$OUT_DIR"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/contextflags_wow64_probe.exe" \
    "$SCRIPT_DIR/contextflags_wow64_probe.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/contextflags_wow64_probe_func.exe" \
    "$SCRIPT_DIR/contextflags_wow64_probe_func.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/contextflags_wow64_probe_ntcontinue.exe" \
    "$SCRIPT_DIR/contextflags_wow64_probe_ntcontinue.c"

"$X86_64_CC" -O0 -g -Wall -Wextra -msse2 -mwindows \
    -o "$OUT_DIR/xmm_mxcsr_continue_probe.exe" \
    "$SCRIPT_DIR/xmm_mxcsr_continue_probe.c"

"$X86_64_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/execute_av_probe.exe" \
    "$SCRIPT_DIR/execute_av_probe.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/trap_rip_probe.exe" \
    "$SCRIPT_DIR/trap_rip_probe.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/int2d_probe.exe" \
    "$SCRIPT_DIR/int2d_probe.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/int29_probe.exe" \
    "$SCRIPT_DIR/int29_probe.c"

"$I686_CC" -O0 -g -Wall -Wextra -mwindows \
    -o "$OUT_DIR/wow64_sw_breakpoint_probe.exe" \
    "$SCRIPT_DIR/wow64_sw_breakpoint_probe.c"

sha256sum "$OUT_DIR/contextflags_wow64_probe.exe" "$OUT_DIR/contextflags_wow64_probe_func.exe" "$OUT_DIR/contextflags_wow64_probe_ntcontinue.exe" "$OUT_DIR/xmm_mxcsr_continue_probe.exe" "$OUT_DIR/execute_av_probe.exe" "$OUT_DIR/trap_rip_probe.exe" "$OUT_DIR/int2d_probe.exe" "$OUT_DIR/int29_probe.exe" "$OUT_DIR/wow64_sw_breakpoint_probe.exe" > "$OUT_DIR/sha256.txt"
file "$OUT_DIR/contextflags_wow64_probe.exe" "$OUT_DIR/contextflags_wow64_probe_func.exe" "$OUT_DIR/contextflags_wow64_probe_ntcontinue.exe" "$OUT_DIR/xmm_mxcsr_continue_probe.exe" "$OUT_DIR/execute_av_probe.exe" "$OUT_DIR/trap_rip_probe.exe" "$OUT_DIR/int2d_probe.exe" "$OUT_DIR/int29_probe.exe" "$OUT_DIR/wow64_sw_breakpoint_probe.exe" > "$OUT_DIR/file.txt"
cat "$OUT_DIR/sha256.txt"
cat "$OUT_DIR/file.txt"
