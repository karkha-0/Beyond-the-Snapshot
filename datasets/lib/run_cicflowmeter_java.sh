#!/usr/bin/env bash
# run_cicflowmeter_java.sh -- convert PCAP(s) to CICFlowMeter CSV features with the Java
# CICFlowMeter (ahlashkari/CICFlowMeter v4), the tool that produced the DTL-IDS-5G flows.
# The Python cicflowmeter differs in units (flow_duration us vs s), sentinels (init_win_byts
# -1 vs 0), the packet-length definition and several feature formulas, so it is not used here.
# The Java tool emits the 84-column `*_Flow.csv` schema of DTL.
#
# Flow params (hardcoded in the tool's Cmd.java): flowTimeout=120s, activityTimeout=5s
# (CICFlowMeter defaults, DTL-matching). Flows are bidirectional (fwd = first packet's src).
#
# Usage:
#   run_cicflowmeter_java.sh <input.pcap|dir> <output.csv|dir>
#     input:   a .pcap/.pcapng file or a directory of pcaps
#     output:  if it ends in .csv  -> single merged-per-pcap CSV written to that path
#              otherwise           -> output DIRECTORY (one <name>_Flow.csv per input pcap)
#
# First run auto-builds the tool (fetches deps from Maven Central, compiles with `javac
# --release 8`, and creates a local libpcap.so shim) under $CFM_HOME/build-cli/. Subsequent
# runs reuse it. Requires: JDK (>=8; JDK 21 is fine at runtime), curl, a system libpcap.
#
# Env overrides:
#   CFM_HOME  path to the CICFlowMeter repository (required)
#   JAVA_HEAP heap for the serial java run (default 6g)
#   CFM_PARALLEL=1  parallel mode (single .pcap -> .csv only): time-split the pcap into chunks and
#                   run CIC on them concurrently, then concat. ~Nx faster on large pcaps. Needs
#                   editcap + capinfos (wireshark-common). Off by default (serial, unchanged).
#     CFM_PARALLEL_HEAP_GB   per-worker heap (default 3); workers = min(nproc-2, free_ram/heap).
#     CFM_CHUNK_MIN_SEC      minimum chunk duration (default 600). Kept >> the 120s flow-timeout so
#                            only flows within ~120s of a chunk boundary are split (logged).

set -euo pipefail

CFM_HOME="${CFM_HOME:?set CFM_HOME to the CICFlowMeter repository}"
BUILD="$CFM_HOME/build-cli"
LIB="$BUILD/lib"
CLASSES="$BUILD/classes"
SHIM="$BUILD/native-shim"
NATIVE="$CFM_HOME/jnetpcap/linux/jnetpcap-1.4.r1425"
RES="$CFM_HOME/src/main/resources"
MAIN="cic.cs.unb.ca.ifm.Cmd"

# This CICFlowMeter build (v4.0) emits verbose column names ("Total Fwd Packet", "FIN Flag
# Count", ...) while DTL-IDS-5G was produced by a version using the abbreviated CICIDS-style
# names ("Tot Fwd Pkts", "FIN Flag Cnt", ...) that encode_dtl.py expects. The 84 columns are
# in IDENTICAL order in both, so we positionally rewrite the header to DTL's canonical names,
# making the output directly encode_dtl-readable. (Guarded on NF==84 so a schema change won't
# be silently mis-mapped.)
CANON_HEADER='Flow ID,Src IP,Src Port,Dst IP,Dst Port,Protocol,Timestamp,Flow Duration,Tot Fwd Pkts,Tot Bwd Pkts,TotLen Fwd Pkts,TotLen Bwd Pkts,Fwd Pkt Len Max,Fwd Pkt Len Min,Fwd Pkt Len Mean,Fwd Pkt Len Std,Bwd Pkt Len Max,Bwd Pkt Len Min,Bwd Pkt Len Mean,Bwd Pkt Len Std,Flow Byts/s,Flow Pkts/s,Flow IAT Mean,Flow IAT Std,Flow IAT Max,Flow IAT Min,Fwd IAT Tot,Fwd IAT Mean,Fwd IAT Std,Fwd IAT Max,Fwd IAT Min,Bwd IAT Tot,Bwd IAT Mean,Bwd IAT Std,Bwd IAT Max,Bwd IAT Min,Fwd PSH Flags,Bwd PSH Flags,Fwd URG Flags,Bwd URG Flags,Fwd Header Len,Bwd Header Len,Fwd Pkts/s,Bwd Pkts/s,Pkt Len Min,Pkt Len Max,Pkt Len Mean,Pkt Len Std,Pkt Len Var,FIN Flag Cnt,SYN Flag Cnt,RST Flag Cnt,PSH Flag Cnt,ACK Flag Cnt,URG Flag Cnt,CWE Flag Count,ECE Flag Cnt,Down/Up Ratio,Pkt Size Avg,Fwd Seg Size Avg,Bwd Seg Size Avg,Fwd Byts/b Avg,Fwd Pkts/b Avg,Fwd Blk Rate Avg,Bwd Byts/b Avg,Bwd Pkts/b Avg,Bwd Blk Rate Avg,Subflow Fwd Pkts,Subflow Fwd Byts,Subflow Bwd Pkts,Subflow Bwd Byts,Init Fwd Win Byts,Init Bwd Win Byts,Fwd Act Data Pkts,Fwd Seg Size Min,Active Mean,Active Std,Active Max,Active Min,Idle Mean,Idle Std,Idle Max,Idle Min,Label'

normalize_header() {  # <csv>  -- swap verbose header for DTL canonical (only if 84 cols)
    local f="$1" nf
    nf="$(head -1 "$f" | awk -F',' '{print NF}')"
    if [[ "$nf" == "84" ]]; then
        { printf '%s\n' "$CANON_HEADER"; tail -n +2 "$f"; } > "$f.hdr" && mv "$f.hdr" "$f"
    else
        log "WARN: $f has $nf cols (expected 84) -- header left as-is (not DTL-normalized)"
    fi
}

MAVEN_JARS=(
  "org/apache/logging/log4j/log4j-core/2.11.0/log4j-core-2.11.0.jar"
  "org/apache/logging/log4j/log4j-api/2.11.0/log4j-api-2.11.0.jar"
  "org/slf4j/slf4j-api/1.7.25/slf4j-api-1.7.25.jar"
  "org/slf4j/slf4j-log4j12/1.7.25/slf4j-log4j12-1.7.25.jar"
  "log4j/log4j/1.2.17/log4j-1.2.17.jar"
  "org/apache/commons/commons-lang3/3.6/commons-lang3-3.6.jar"
  "org/apache/commons/commons-math3/3.5/commons-math3-3.5.jar"
  "commons-io/commons-io/2.5/commons-io-2.5.jar"
  "com/google/guava/guava/23.6-jre/guava-23.6-jre.jar"
  "nz/ac/waikato/cms/weka/weka-stable/3.6.14/weka-stable-3.6.14.jar"
  "org/jfree/jfreechart/1.5.0/jfreechart-1.5.0.jar"
  "org/apache/tika/tika-core/1.17/tika-core-1.17.jar"
)

log(){ echo "[cfm-java] $*" >&2; }

build_if_needed() {
    # already built?
    if [[ -d "$CLASSES" && -n "$(find "$CLASSES" -name '*.class' 2>/dev/null | head -1)" \
          && "$(ls "$LIB"/*.jar 2>/dev/null | wc -l)" -ge 13 && -e "$SHIM/libpcap.so" ]]; then
        return 0
    fi
    log "building CICFlowMeter (one-time) under $BUILD ..."
    command -v javac >/dev/null || { log "FATAL: javac not found"; exit 3; }
    command -v curl  >/dev/null || { log "FATAL: curl not found";  exit 3; }
    [[ -d "$NATIVE" ]] || { log "FATAL: jnetpcap native dir missing: $NATIVE"; exit 3; }

    mkdir -p "$LIB" "$CLASSES" "$SHIM"
    # 1. dependency jars
    local base="https://repo1.maven.org/maven2"
    for j in "${MAVEN_JARS[@]}"; do
        local f="$LIB/$(basename "$j")"
        [[ -s "$f" ]] || curl -fsSL "$base/$j" -o "$f" || { log "FATAL: fetch $(basename "$j")"; exit 4; }
    done
    cp -f "$NATIVE/jnetpcap.jar" "$LIB/jnetpcap-1.4.1.jar"
    # 2. compile (exclude the alt-main CICFlowMeter.java, per upstream build.gradle)
    local cp; cp="$(ls "$LIB"/*.jar | paste -sd':')"
    find "$CFM_HOME/src/main/java" -name '*.java' ! -name 'CICFlowMeter.java' > "$BUILD/srcs.txt"
    javac --release 8 -encoding UTF-8 -cp "$cp" -d "$CLASSES" "@$BUILD/srcs.txt" \
        || { log "FATAL: compile failed"; exit 5; }
    # 3. libpcap.so shim (jnetpcap needs the unversioned soname; -dev may be absent)
    local pcap
    pcap="$(ldconfig -p 2>/dev/null | grep -oE '/[^ ]*libpcap\.so\.[0-9.]+' | head -1)"
    [[ -n "$pcap" ]] || pcap="$(find /usr/lib -name 'libpcap.so.*' 2>/dev/null | head -1)"
    [[ -n "$pcap" ]] || { log "FATAL: no system libpcap found"; exit 6; }
    ln -sf "$pcap" "$SHIM/libpcap.so"
    log "build complete: $(find "$CLASSES" -name '*.class' | wc -l) classes, libpcap -> $pcap"
}

# ---- args ----
[[ $# -eq 2 ]] || { echo "usage: $0 <input.pcap|dir> <output.csv|dir>" >&2; exit 2; }
INPUT="$1"; OUTPUT="$2"
[[ -e "$INPUT" ]] || { log "input not found: $INPUT"; exit 4; }

build_if_needed
CP="$CLASSES:$(ls "$LIB"/*.jar | paste -sd':'):$RES"

run_cmd() {  # <input-pcap-or-dir> <output-dir>
    # JAVA_HEAP overridable (default 6g); large pcaps hold many concurrent flows (120s timeout).
    LD_LIBRARY_PATH="$SHIM:$NATIVE${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
        java "-Xmx${JAVA_HEAP:-6g}" -Djava.library.path="$NATIVE" -cp "$CP" "$MAIN" "$1" "$2"
}

# Parallel single-CSV mode: split the pcap by TIME into chunks and run CIC on them concurrently.
# CIC is single-threaded per pcap, so this is the only way to use >1 core. Chunks are >= a minimum
# duration (>> the 120s flow-timeout), so only flows crossing a chunk boundary are cut into two
# partial flows -- a small, LOGGED fraction. Output is identical schema to serial mode.
run_parallel_csv() {  # <input.pcap> <output.csv>
    local input="$1" output="$2"
    command -v editcap  >/dev/null || { log "FATAL: editcap not found (wireshark-common) for CFM_PARALLEL"; exit 8; }
    command -v capinfos >/dev/null || { log "FATAL: capinfos not found (wireshark-common) for CFM_PARALLEL"; exit 8; }

    # workers = min(cores-2, free_ram / per-worker-footprint). The footprint is heap plus native
    # overhead: jnetpcap holds packets off-heap, so a worker uses about heap + 2g
    # (CFM_NATIVE_OVERHEAD_GB, default 2).
    local cores free_gb heap_gb overhead_gb foot_gb workers
    cores="$(nproc)"; cores=$(( cores > 2 ? cores - 2 : 1 ))
    free_gb="$(awk '/MemAvailable/{printf "%d", $2/1024/1024}' /proc/meminfo)"
    heap_gb="${CFM_PARALLEL_HEAP_GB:-3}"
    overhead_gb="${CFM_NATIVE_OVERHEAD_GB:-2}"
    foot_gb=$(( heap_gb + overhead_gb ))
    workers=$(( free_gb / foot_gb )); (( workers < 1 )) && workers=1
    (( workers > cores )) && workers=cores

    # capture duration -> chunk interval (aim ~2 chunks/worker for load balance, but >= CHUNK_MIN_SEC)
    local dur chunk_min interval nchunks
    chunk_min="${CFM_CHUNK_MIN_SEC:-600}"
    # LC_ALL=C -> dot decimal, no locale thousands separators.
    dur="$(LC_ALL=C capinfos -u "$input" 2>/dev/null | grep -i 'duration' | grep -oE '[0-9]+(\.[0-9]+)?' | head -1)"
    if [[ -z "$dur" ]]; then log "WARN: capinfos gave no duration -> serial run"; run_cmd "$input" "$(dirname "$output")/.cfm_serial_out"; return 1; fi
    interval=$(( ${dur%.*} / (workers * 2) )); (( interval < chunk_min )) && interval=$chunk_min
    nchunks=$(( (${dur%.*} + interval - 1) / interval ))
    if (( nchunks <= 1 )); then
        log "pcap too short to split (dur=${dur%.*}s, interval=${interval}s) -> serial run"
        local tmp; tmp="$(mktemp -d "${TMPDIR:-/tmp}/cfmjava_XXXXXX")"
        run_cmd "$input" "$tmp"; mv "$(ls "$tmp"/*_Flow.csv | head -1)" "$output"; rm -rf "$tmp"
        normalize_header "$output"; return 0
    fi

    # Put chunks on the OUTPUT's filesystem (the big data disk), not /tmp -- a multi-GB pcap
    # splits into ~its own size again, which would blow a small/tmpfs /tmp.
    local chunkdir outdir tmpbase
    tmpbase="$(dirname "$output")"
    chunkdir="$(mktemp -d "$tmpbase/.cfm_chunks_XXXXXX")"
    outdir="$(mktemp -d "$tmpbase/.cfm_out_XXXXXX")"
    log "parallel: dur=${dur%.*}s -> ~${nchunks} chunks of ${interval}s, ${workers} workers x ${heap_gb}g heap (~${foot_gb}g RSS/worker, ${free_gb}g free)"
    editcap -i "$interval" "$input" "$chunkdir/chunk.pcap" || { log "FATAL: editcap split failed"; rm -rf "$chunkdir" "$outdir"; exit 8; }

    # Run CIC on each chunk concurrently. Success = java exit 0. A chunk that aborts (native crash /
    # OOM) has ANY partial CSV deleted and its name recorded, so truncated data is never merged.
    export CP SHIM NATIVE MAIN
    export CFM_WHEAP="${heap_gb}g" CFM_OUTDIR="$outdir"
    local failfile="$outdir/.failed"; : > "$failfile"; export CFM_FAILFILE="$failfile"
    find "$chunkdir" -name 'chunk*.pcap' -print0 | xargs -0 -P "$workers" -I{} bash -c '
        f="$1"; out="$CFM_OUTDIR/$(basename "$f")_Flow.csv"; err="$CFM_OUTDIR/$(basename "$f").err"
        if LD_LIBRARY_PATH="$SHIM:$NATIVE" java "-Xmx$CFM_WHEAP" -Djava.library.path="$NATIVE" \
               -cp "$CP" "$MAIN" "$f" "$CFM_OUTDIR" >/dev/null 2>"$err"; then rm -f "$err"
        else rm -f "$out"; echo "$f" >> "$CFM_FAILFILE"; fi   # keep .err for diagnosis
    ' _ {}

    # Retry failed chunks SERIALLY at the full serial heap. The whole-pcap serial run uses this heap
    # fine, so one small chunk will too -- unless it is a genuine data/hardware fault, in which case
    # we HARD-FAIL rather than ship an incomplete CSV.
    if [[ -s "$failfile" ]]; then
        local nfail retryfail=0 rf rout
        nfail=$(wc -l < "$failfile")
        log "WARN: $nfail chunk(s) aborted under parallel (likely memory contention) -> retrying serially at ${JAVA_HEAP:-6g}"
        while IFS= read -r rf; do
            rout="$outdir/$(basename "$rf")_Flow.csv"; rerr="$outdir/$(basename "$rf").err"; rm -f "$rout"
            if LD_LIBRARY_PATH="$SHIM:$NATIVE" java "-Xmx${JAVA_HEAP:-6g}" -Djava.library.path="$NATIVE" \
                   -cp "$CP" "$MAIN" "$rf" "$outdir" >/dev/null 2>"$rerr"; then
                log "  recovered: $(basename "$rf")"; rm -f "$rerr"
            else
                log "  STILL FAILING: $(basename "$rf") -- java said:"
                tail -n 3 "$rerr" 2>/dev/null | sed 's/^/      | /' >&2
                retryfail=$((retryfail+1))
            fi
        done < "$failfile"
        if (( retryfail > 0 )); then
            log "FATAL: $retryfail chunk(s) unprocessable even serially at ${JAVA_HEAP:-6g} -> likely a real"
            log "       data/hardware fault (the whole-pcap serial run works, so it is not the tool). Output"
            log "       would be INCOMPLETE -> no CSV written. Re-run, or use PARALLEL_CIC=False (serial)."
            rm -rf "$chunkdir" "$outdir"; exit 9
        fi
    fi
    rm -f "$failfile"

    # Concat: header from the first chunk csv, data-only from the rest. All chunks are now java-exit-0.
    local first=1 got=0
    : > "$output"
    for csv in "$outdir"/*_Flow.csv; do
        [[ -e "$csv" ]] || continue
        got=$((got+1))
        if (( first )); then cat "$csv" >> "$output"; first=0; else tail -n +2 "$csv" >> "$output"; fi
    done
    rm -rf "$chunkdir" "$outdir"
    (( got > 0 )) || { log "FATAL: no chunk produced a _Flow.csv"; rm -f "$output"; exit 7; }
    normalize_header "$output"
    log "parallel done: merged $got chunk CSV(s), all processed OK; ~$((got-1)) chunk-boundary(ies) may split a few flows"
}

if [[ "${CFM_PARALLEL:-0}" == "1" && "$OUTPUT" == *.csv && -f "$INPUT" ]]; then
    # parallel single-CSV mode (opt-in): time-split + concurrent CIC + concat
    run_parallel_csv "$INPUT" "$OUTPUT"
    log "wrote $OUTPUT  rows=$(($(wc -l < "$OUTPUT")-1))  cols=$(head -1 "$OUTPUT"|awk -F',' '{print NF}')  (parallel, DTL-normalized header)"
elif [[ "$OUTPUT" == *.csv ]]; then
    # single-CSV mode: Cmd writes <name>_Flow.csv into a folder; move it to OUTPUT
    TMP="$(mktemp -d "${TMPDIR:-/tmp}/cfmjava_XXXXXX")"
    run_cmd "$INPUT" "$TMP"
    produced="$(ls "$TMP"/*_Flow.csv 2>/dev/null | head -1 || true)"
    [[ -n "$produced" ]] || { log "FATAL: no _Flow.csv produced"; rm -rf "$TMP"; exit 7; }
    mkdir -p "$(dirname "$OUTPUT")"
    mv "$produced" "$OUTPUT"
    rm -rf "$TMP"
    normalize_header "$OUTPUT"
    log "wrote $OUTPUT  rows=$(($(wc -l < "$OUTPUT")-1))  cols=$(head -1 "$OUTPUT"|awk -F',' '{print NF}')  (DTL-normalized header)"
else
    mkdir -p "$OUTPUT"
    run_cmd "$INPUT" "$OUTPUT"
    for csv in "$OUTPUT"/*_Flow.csv; do [[ -e "$csv" ]] && normalize_header "$csv"; done
    n=$(ls "$OUTPUT"/*_Flow.csv 2>/dev/null | wc -l)
    log "wrote $n _Flow.csv file(s) -> $OUTPUT  (DTL-normalized headers)"
fi
