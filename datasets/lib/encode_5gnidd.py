#!/usr/bin/env python3
"""
encode_5gnidd.py
----------------
Project a *labelled Argus flow CSV* (output of label_flows.py --flow-tool argus,
which in turn consumes run_argus.sh output) onto the EXACT column vocabulary of
the 5G-NIDD reference `Encoded.csv`, producing an ML-ready, one-hot encoded
matrix with the same columns as the reference.

Encoding is a separate step from label_flows.py because one-hot encoding is
specific to the Argus/5G-NIDD schema (the CICFlowMeter tables use encode_dtl.py),
and the labeled CSV stays available with its raw features.

The reference `Encoded.csv` is already encoded, so this script runs only on the
simulated side. It reads the reference header to learn the target
column set -- nothing is hard-coded, so if the reference changes, the output
follows.

Kept (projected onto the reference columns):
  - 44 numeric Argus features present in Encoded.csv (Seq, Dur, RunTime, Mean,
    Sum, Min, Max, sTos/dTos, sTtl/dTtl, TotPkts.., Load.., Rate.., TCP fields..)
  - One-hot dummies for Proto, State, sDSb+dDSb (merged namespace), Flgs.
  - Label columns: Label, Attack Type, Attack Tool.

Removed / not emitted:
  - Identity & forensic columns (SrcAddr, DstAddr, MACs, Sport, Dport, OUIs,
    VLAN, MPLS, AS, timestamps) -- absent from Encoded.csv, dropped here.
  - Argus columns the reference dropped (e.g. StdDev, IdleTime, jitter,
    inter-packet distributions) -- not in target -> dropped.
  - Raw categorical columns (Proto/State/sDSb/dDSb/Flgs) -- replaced by dummies.
  - The reference's `Unnamed: 0` pandas index artifact.

Encoding notes:
  - run_argus.sh uses `ra -n`, so the sim Proto column is NUMERIC (6/17/1).
    The reference proto dummies are NAMES (tcp/udp/icmp). We map number->name
    (6->tcp, 17->udp, 1->icmp, 58->ipv6-icmp, 132->sctp); unmapped numbers fall
    back to the reference numeric-proto dummies ('4','39','52','54') if present,
    else to the proto-other column ('e        ').
  - The reference has a `Cause` one-hot group (Start/Status/Shutdown); run_argus
    does not emit Cause, so those columns are present but all-zero in the output.
  - Reference dummies absent in the simulation (rare states, L2 protos, etc.)
    are present but all-zero -- correct: the sim simply never produced them.
  - sim categorical values with NO matching reference column are dropped and
    logged (see the "unmapped categorical values" report).

Usage:
  python3 encode_5gnidd.py \\
      --flows     /path/to/upf_flow_labeled.csv \\
      --reference <path to 5G-NIDD Encoded.csv> \\
      --output    /path/to/encoded_5gnidd.csv
"""

import argparse
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

DEFAULT_REFERENCE = None

# Argus/IANA protocol number -> 5G-NIDD reference dummy name.
PROTO_NUM2NAME = {1: "icmp", 6: "tcp", 17: "udp", 58: "ipv6-icmp", 132: "sctp"}

# Raw categorical source columns that the reference one-hot encodes.
# Cause is intentionally listed but absent from run_argus output -> all-zero.
CATEGORICAL_SOURCES = ["Proto", "State", "sDSb", "dDSb", "Flgs", "Cause"]

LABEL_OUT_COLS = ["Label", "Attack Type", "Attack Tool"]


def _flgs_col_name(flgs_val: str) -> str:
    """Normalise a raw Argus Flgs value to the Encoded.csv column format.

    Argus `ra` emits Flgs with variable internal padding; the reference uses
    ' {flag}' right-padded to 10 chars (e.g. ' e        ', ' *    f   ').
    Empty/all-whitespace -> 10 spaces (no reference column -> ignored).
    """
    stripped = str(flgs_val).strip()
    if not stripped:
        return " " * 10
    return (" " + stripped).ljust(10)[:10]


def build_value_mapper(target_set):
    """Return {source_col -> fn(value)->target_colname_or_None}.

    Each function maps a single raw categorical value to the reference dummy
    column it should set, or None if the value has no matching column.
    """
    # Identify the proto-other column: strips to 'e' but (unlike the Flgs ' e..'
    # column) has NO leading space.
    proto_other = next(
        (c for c in target_set if c.rstrip() == "e" and not c.startswith(" ")),
        None,
    )

    def map_proto(v):
        s = str(v).strip().lower()
        if s in ("", "nan"):
            return None
        try:
            n = int(float(s))
        except ValueError:
            return s if s in target_set else proto_other  # 'arp','llc','lldp'..
        name = PROTO_NUM2NAME.get(n)
        if name and name in target_set:
            return name
        if str(n) in target_set:          # reference numeric-proto dummies
            return str(n)
        return proto_other

    def map_state(v):
        s = str(v).strip().upper()
        if not s or s == "NAN":
            return None
        return s if s in target_set else None

    def map_dsb(v):
        s = str(v).strip()
        if s == "" or s.lower() == "nan":
            return "nan" if "nan" in target_set else None
        return s if s in target_set else None

    def map_flgs(v):
        c = _flgs_col_name(v)
        return c if c in target_set else None

    def map_cause(v):
        s = str(v).strip()
        return s if s in target_set else None

    return {
        "Proto": map_proto,
        "State": map_state,
        "sDSb": map_dsb,
        "dDSb": map_dsb,
        "Flgs": map_flgs,
        "Cause": map_cause,
    }


def parse_args():
    p = argparse.ArgumentParser(
        description="Encode labelled Argus flows onto the 5G-NIDD Encoded.csv vocabulary.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--flows", required=True,
                   help="Labelled Argus flow CSV (label_flows.py --flow-tool argus output).")
    p.add_argument("--reference", required=True,
                   help="Reference Encoded.csv whose column vocabulary is the target.")
    p.add_argument("--output", default=None,
                   help="Output CSV path (default: <flows-dir>/encoded_5gnidd.csv).")
    p.add_argument("--label-col", default="label",
                   help="Name of the label column in --flows.")
    p.add_argument("--attack-col", default="attack_type",
                   help="Name of the attack-type column in --flows.")
    p.add_argument("--attack-tool", default="Synthetic",
                   help="Constant value written to the 'Attack Tool' column "
                        "(the simulation has no real capture tool).")
    p.add_argument("--chunksize", type=int, default=200_000,
                   help="Rows per processing chunk (memory bound).")
    return p.parse_args()


def main():
    args = parse_args()
    flows_path = Path(args.flows).resolve()
    if args.output is None:
        out_path = flows_path.parent / "encoded_5gnidd.csv"
    else:
        out_path = Path(args.output).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)

    # --- target vocabulary from the reference header (drop index artifact) ---
    ref_cols = list(pd.read_csv(args.reference, nrows=0).columns)
    target = [c for c in ref_cols if not c.startswith("Unnamed")]
    target_set = set(target)

    # Numeric feature columns = target columns that appear verbatim in the flow
    # CSV (dummies/labels are named differently, so this isolates the numerics).
    flow_cols = list(pd.read_csv(flows_path, nrows=0).columns)
    flow_set = set(flow_cols)
    numeric_cols = [c for c in target if c in flow_set and c not in LABEL_OUT_COLS]
    dummy_cols = [c for c in target
                  if c not in numeric_cols and c not in LABEL_OUT_COLS]

    # TCP-only / backward-direction / VLAN fields that Argus leaves empty (NaN) on UDP or one-way
    # flows -- the reference keeps these NaN, so they are not filled with 0 (see the fillna site).
    NAN_PRESERVE_COLS = {"SrcWin", "DstWin", "SrcGap", "DstGap", "SrcTCPBase", "DstTCPBase",
                         "sVid", "dVid", "dTos", "dTtl", "dHops"}
    NUMERIC_FILL_COLS = [c for c in numeric_cols if c not in NAN_PRESERVE_COLS]

    mappers = build_value_mapper(target_set)

    print(f"Reference        : {args.reference}")
    print(f"Flows            : {flows_path}")
    print(f"Output           : {out_path}")
    print(f"Target columns   : {len(target)}  "
          f"(numeric={len(numeric_cols)}, dummy={len(dummy_cols)}, label={len(LABEL_OUT_COLS)})")

    label_map = {"malicious": "Malicious", "benign": "Benign", "": ""}
    cols_ever_set = set()
    unmapped = Counter()
    n_rows = 0
    wrote_header = False

    with open(out_path, "w", newline="") as out_fh:
        for chunk in pd.read_csv(flows_path, chunksize=args.chunksize,
                                 dtype=str, low_memory=False):
            # drop duplicate header rows argus ra sometimes emits
            if "SrcAddr" in chunk.columns:
                chunk = chunk[chunk["SrcAddr"] != "SrcAddr"]
            if chunk.empty:
                continue
            n = len(chunk)
            enc = pd.DataFrame(0, index=range(n), columns=target, dtype="int64")

            # numeric passthrough
            for c in numeric_cols:
                enc[c] = pd.to_numeric(chunk[c].to_numpy(), errors="coerce")
            # Argus leaves TCP-only / backward-direction fields empty (-> NaN) on UDP / one-way flows.
            # The reference keeps those NaN, so only the always-present columns are filled with 0.
            enc[NUMERIC_FILL_COLS] = enc[NUMERIC_FILL_COLS].fillna(0)

            # one-hot dummies via value -> target-column mapping
            for src, fn in mappers.items():
                if src not in chunk.columns:
                    continue
                colnames = chunk[src].map(fn)
                valid = colnames.dropna()
                for cname in pd.unique(valid):
                    mask = (colnames == cname).to_numpy()
                    enc.loc[mask, cname] = 1
                    cols_ever_set.add(cname)
                # log values that mapped nowhere
                miss = chunk[src][colnames.isna() & chunk[src].notna()]
                unmapped.update((f"{src}={v}" for v in miss if str(v).strip()))

            # label columns
            lab = chunk[args.label_col].str.strip().str.lower() if args.label_col in chunk else pd.Series([""] * n)
            enc["Label"] = lab.map(label_map).fillna(lab).to_numpy()
            enc["Attack Type"] = (chunk[args.attack_col].to_numpy()
                                  if args.attack_col in chunk else "")
            enc["Attack Tool"] = args.attack_tool

            enc = enc[target]  # enforce reference column order
            enc.to_csv(out_fh, header=not wrote_header, index=False)
            wrote_header = True
            n_rows += n

    print(f"\nEncoded {n_rows:,} flows -> {out_path}")
    zero_dummies = [c for c in dummy_cols if c not in cols_ever_set]
    print(f"Reference dummies never set (all-zero in sim): {len(zero_dummies)}/{len(dummy_cols)}")
    if zero_dummies:
        print("  " + ", ".join(repr(c) for c in zero_dummies[:25])
              + (" ..." if len(zero_dummies) > 25 else ""))
    if unmapped:
        print(f"Unmapped categorical values (dropped): {len(unmapped)} distinct")
        for v, c in unmapped.most_common(15):
            print(f"  {v!r}: {c:,}")


if __name__ == "__main__":
    main()
