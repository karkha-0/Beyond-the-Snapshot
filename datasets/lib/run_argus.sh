#!/usr/bin/env bash
# run_argus.sh -- convert a PCAP (or a directory of PCAPs) into a CSV with the
# 5G-NIDD Argus column names, one row per Argus flow record.
#
# Usage:
#   run_argus.sh <input.pcap|dir> <output.csv> [bpf_filter]
#
# The optional BPF filter restricts the conversion to a subset of the traffic,
# e.g. 'src net 10.14.0.0/16' keeps only the packets sent by the UEs.
#
# Environment:
#   SINTERVAL  argus status interval in seconds (default 5)
#   CLUSTER    1 = merge the records of each 5-tuple with racluster (default 0, off)
#
# The label columns (Label, Attack Type, Attack Tool) are added later by label_flows.py.
#
# Requires argus and ra 3.0.8.2 (Debian/Ubuntu packages argus-server, argus-client).

set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "usage: $0 <input.pcap|dir> <output.csv> [bpf_filter]" >&2
    exit 2
fi

INPUT="$1"
OUTPUT="$2"
BPF="${3:-}"

# argus status interval in seconds
SINTERVAL="${SINTERVAL:-5}"

# argus is installed to /usr/sbin on Debian/Ubuntu; add it to PATH if needed.
[[ ":$PATH:" != *":/usr/sbin:"* ]] && export PATH="/usr/sbin:$PATH"

command -v argus >/dev/null 2>&1 || { echo "argus not found in PATH (tried /usr/sbin)" >&2; exit 3; }
command -v ra    >/dev/null 2>&1 || { echo "ra not found in PATH"    >&2; exit 3; }

# --- Argus field list -------------------------------------------------------
# Order MUST match the header line written below. Each name is a documented
# Argus field label (see ra.print.1 / argus(8)).
FIELDS=(
    stime ltime trans flgs seq dur runtime idle mean stddev sum min max
    smac dmac soui doui
    saddr daddr proto sport dport
    stos dtos sdsb ddsb sco dco
    sttl dttl shops dhops sipid dipid smpls dmpls
    sas das ias
    pkts spkts dpkts bytes sbytes dbytes
    appbytes sappbytes dappbytes
    pcr offset smeansz dmeansz
    load sload dload loss sloss dloss ploss
    retrans sretrans dretrans pretrans
    sgap dgap rate srate drate
    dir sintpkt sintdist sintpktact sintdistact sintpktidl sintdistidl
    dintpkt dintdist dintpktact dintdistact dintpktidl
    sjitact djit djitact
    state suser duser swin dwin
    svlan dvlan svid dvid svpri dvpri
    srng erng stcpb dtcpb tcprtt synack ackdat tcpopt
)

# Matching CSV header (5G-NIDD column names, omitting cluster-derived fields).
HEADER="StartTime,LastTime,Trans,Flgs,Seq,Dur,RunTime,IdleTime,Mean,StdDev,Sum,Min,Max,\
SrcMac,DstMac,SrcOui,DstOui,\
SrcAddr,DstAddr,Proto,Sport,Dport,\
sTos,dTos,sDSb,dDSb,sCo,dCo,\
sTtl,dTtl,sHops,dHops,sIpId,dIpId,sMpls,dMpls,\
sAS,dAS,iAS,\
TotPkts,SrcPkts,DstPkts,TotBytes,SrcBytes,DstBytes,\
TotAppByte,SAppBytes,DAppBytes,\
PCRatio,Offset,sMeanPktSz,dMeanPktSz,\
Load,SrcLoad,DstLoad,Loss,SrcLoss,DstLoss,pLoss,\
Retrans,SrcRetra,DstRetra,pRetran,\
SrcGap,DstGap,Rate,SrcRate,DstRate,\
Dir,SIntPkt,SIntDist,SIntPktAct,SIntActDist,SIntPktIdl,SIntIdlDist,\
DIntPkt,DIntDist,DIntPktAct,DIntActDist,DIntPktIdl,\
SrcJitAct,DstJitter,DstJitAct,\
State,srcUdata,dstUdata,SrcWin,DstWin,\
sVlan,dVlan,sVid,dVid,sVpri,dVpri,\
SRange,ERange,SrcTCPBase,DstTCPBase,TcpRtt,SynAck,AckDat,TcpOpt"

# --- Stage 0: optional BPF pre-filter via tcpdump --------------------------
# (argus's own filter syntax is unreliable, tcpdump compiles the BPF instead)
if [[ -n "$BPF" ]]; then
    command -v tcpdump >/dev/null 2>&1 || {
        echo "tcpdump not found (required when a BPF filter is given)" >&2
        exit 3
    }
    # Sanity check: reject the obvious placeholder a user might paste verbatim.
    if [[ "$BPF" == "bpf_filter" || "$BPF" == "BPF" || "$BPF" == "filter" ]]; then
        echo "BPF filter looks like a placeholder ('$BPF'). Use a real" >&2
        echo "expression, e.g.  'src net 10.14.0.0/16'" >&2
        exit 2
    fi
fi

# --- Stage 1: PCAP(s) -> single argus binary file --------------------------
TMP_ARGUS="$(mktemp --suffix=.argus)"
TMP_PCAP=""
cleanup() { rm -f "$TMP_ARGUS" "$TMP_PCAP"; }
trap cleanup EXIT

# Collect input pcap(s) into REAL_PCAPS.
if [[ -d "$INPUT" ]]; then
    PCAPS=("$INPUT"/*.pcap "$INPUT"/*.pcapng)
    REAL_PCAPS=()
    for p in "${PCAPS[@]}"; do
        [[ -f "$p" ]] && REAL_PCAPS+=("$p")
    done
    if [[ ${#REAL_PCAPS[@]} -eq 0 ]]; then
        echo "no .pcap or .pcapng files found in: $INPUT" >&2
        exit 4
    fi
    echo "[argus] discovered ${#REAL_PCAPS[@]} pcap(s) in $INPUT" >&2
else
    if [[ ! -f "$INPUT" ]]; then
        echo "input not found: $INPUT" >&2
        exit 4
    fi
    REAL_PCAPS=("$INPUT")
fi

# If a BPF filter was supplied, concatenate-and-filter all input pcaps into
# a single temporary pcap and use that as the argus input.
if [[ -n "$BPF" ]]; then
    TMP_PCAP="$(mktemp --suffix=.pcap)"
    echo "[tcpdump] applying BPF filter: $BPF" >&2
    # mergecap/tcpdump merge: tcpdump only reads one file at a time, so
    # process each input and append. For a single input this is just one call.
    if [[ ${#REAL_PCAPS[@]} -eq 1 ]]; then
        tcpdump -r "${REAL_PCAPS[0]}" -w "$TMP_PCAP" "$BPF"
    else
        if command -v mergecap >/dev/null 2>&1; then
            MERGED="$(mktemp --suffix=.pcap)"
            mergecap -w "$MERGED" "${REAL_PCAPS[@]}"
            tcpdump -r "$MERGED" -w "$TMP_PCAP" "$BPF"
            rm -f "$MERGED"
        else
            echo "mergecap not found (needed to merge multiple pcaps before filtering)" >&2
            exit 3
        fi
    fi
    KEPT=$(tcpdump -r "$TMP_PCAP" 2>/dev/null | wc -l)
    echo "[tcpdump] kept $KEPT packet(s) after filter" >&2
    [[ "$KEPT" -eq 0 ]] && {
        echo "BPF filter matched zero packets -- check the expression and UE subnet" >&2
        exit 5
    }
    echo "[argus] reading filtered pcap (FAR status interval -S ${SINTERVAL}s)" >&2
    argus -S "$SINTERVAL" -m -r "$TMP_PCAP" -w "$TMP_ARGUS"
else
    echo "[argus] reading ${#REAL_PCAPS[@]} pcap(s) (FAR status interval -S ${SINTERVAL}s)" >&2
    argus -S "$SINTERVAL" -m -r "${REAL_PCAPS[@]}" -w "$TMP_ARGUS"
fi

# --- Stage 2: optional 5-tuple aggregation with racluster (CLUSTER=1; default off) -----
# racluster merges all records of a 5-tuple with no idle bound.
SRC_ARGUS="$TMP_ARGUS"
if [[ "${CLUSTER:-0}" != "0" ]]; then
    if command -v racluster >/dev/null 2>&1; then
        TMP_CLUSTER="$(mktemp --suffix=.argus)"
        # Augment trap so the new tmp file is cleaned up on any exit path.
        trap 'rm -f "$TMP_ARGUS" "$TMP_PCAP" "$TMP_CLUSTER"' EXIT
        echo "[racluster] aggregating by 5-tuple (saddr daddr proto sport dport)" >&2
        # `- not man` excludes Argus MAN (management/status) records.
        racluster -r "$TMP_ARGUS" -w "$TMP_CLUSTER" \
                  -m saddr daddr proto sport dport \
                  - not man
        SRC_ARGUS="$TMP_CLUSTER"
    else
        echo "[racluster] binary not found in PATH -- emitting per-record rows;" >&2
        echo "           aggregation columns (Trans/RunTime/Mean/...) will be empty." >&2
        echo "           install with: apt-get install argus-client" >&2
    fi
fi

# --- Stage 3: argus/cluster binary -> unified CSV with 5G-NIDD columns ------
echo "[ra] writing unified CSV to $OUTPUT" >&2
mkdir -p "$(dirname "$OUTPUT")"

# -n: don't resolve ports/protocols to names (keep numeric).
# -c ,: comma-delimited.
# -p 6: 6-digit fractional time precision (matches typical 5G-NIDD style).
# -L 0: suppress ra's own header line.
{
    echo "$HEADER"
    # `- not man` drops the Argus management (MAN) records, which are periodic summaries, not flows.
    ra -r "$SRC_ARGUS" -n -c , -p 6 -L 0 -s "${FIELDS[@]}" - not man
} > "$OUTPUT"

ROWS=$(($(wc -l < "$OUTPUT") - 1))
echo "[done] $OUTPUT rows=$ROWS" >&2
