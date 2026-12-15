#!/usr/bin/env python3
"""
create_metadata.py
------------------
Generate a WhiffSuite / extended-analysis metadata.json for a labeled
flow CSV produced by the TC-003 feature extraction pipeline.

Supports two flow tools:
  argus        -- Argus 3.0.8.2 ra output (SrcAddr, DstAddr, Sport, Dport, ...)
  cicflowmeter -- CICFlowMeter output (src_ip, dst_ip, src_port, dst_port, ...)

The script:
  1. Reads the labeled CSV (or a sample of it).
  2. Auto-detects numeric vs string columns.
  3. Maps well-known fields (IP, port, label, bytes, packets) from the
     chosen flow-tool's column schema.
  4. Writes metadata.json to --output.

Usage:
  python3 create_metadata.py \
    --csv        flows.csv \
    --dataset-id d_5gnidd_faithful_mini \
    --flow-tool  argus \
    --label-field label \
    --benign-label benign \
    --background-ports 22 25 53 67 68 80 111 123 161 179 389 427 443 520 1723 1900 \
    --output     ../datasetAnalysis/WhiffSuite/d_metadata/d_5gnidd_faithful_mini/metadata.json

  python3 create_metadata.py \\
    --csv        /path/to/upf_flows_cic_labeled.csv \\
    --dataset-id d_softwarex_v2 \\
    --flow-tool  cicflowmeter \\
    --label-field label \\
    --benign-label benign \\
    --background-ports 53 80 5000 5001 9999 \\
    --output     ../datasetAnalysis/WhiffSuite/d_metadata/d_softwarex_v2/metadata.json
"""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

# ---------------------------------------------------------------------------
# Per-tool field schema
# ---------------------------------------------------------------------------
# Each schema maps logical WhiffSuite field names to the actual CSV column
# name for that tool. Fields marked None are not present for that tool.
SCHEMAS = {
    "argus": {
        "label_field":               "label",
        "dst_port":                  "Dport",
        "backward_packets_field":    "DstPkts",
        "source_bytes_field":        "SrcBytes",
        "destination_bytes_field":   "DstBytes",
        "timestamp_field":           "StartTime",
        "timestamp_format":          None,          # Argus uses relative sim seconds
        "source_ip_field":           "SrcAddr",
        "destination_ip_field":      "DstAddr",
        # Columns that are always non-numeric in Argus ra output
        "known_string_cols": {
            "StartTime", "LastTime", "Flgs", "SrcMac", "DstMac", "SrcOui", "DstOui",
            "SrcAddr", "DstAddr", "Proto", "sCo", "dCo", "sMpls", "dMpls",
            "sAS", "dAS", "iAS", "Dir", "SIntDist", "SIntActDist", "SIntIdlDist",
            "DIntDist", "DIntActDist", "SrcJitAct", "DstJitter", "DstJitAct",
            "State", "srcUdata", "dstUdata", "sVlan", "dVlan", "sVid", "dVid",
            "sVpri", "dVpri", "TcpOpt", "Seq",
        },
        # Columns added by the labelling step
        "control_cols": {"label", "attack_type", "direction"},
    },
    "cicflowmeter": {
        "label_field":               "label",
        "dst_port":                  "dst_port",
        "backward_packets_field":    "tot_bwd_pkts",
        "source_bytes_field":        "totlen_fwd_pkts",
        "destination_bytes_field":   "totlen_bwd_pkts",
        "timestamp_field":           "timestamp",
        "timestamp_format":          "%Y-%m-%d %H:%M:%S",
        "source_ip_field":           "src_ip",
        "destination_ip_field":      "dst_ip",
        "known_string_cols": {
            "src_ip", "dst_ip", "timestamp", "flow_id",
        },
        "control_cols": {"label", "attack_type", "direction"},
    },
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def detect_column_types(df: pd.DataFrame, known_string: set, control: set):
    """
    Return (numeric_cols, string_cols) by attempting pd.to_numeric on each
    column, guided by the known_string hint set.
    """
    numeric_cols, string_cols = [], []
    for col in df.columns:
        if col in control:
            continue
        if col in known_string:
            string_cols.append(col)
            continue
        converted = pd.to_numeric(df[col], errors="coerce")
        non_null = converted.dropna()
        if len(non_null) == 0:
            # all NaN after coerce → string/empty
            string_cols.append(col)
        elif non_null.count() / max(len(df), 1) >= 0.8:
            # ≥80% of rows parse as numeric → numeric
            numeric_cols.append(col)
        else:
            string_cols.append(col)
    return numeric_cols, string_cols


def detect_zero_variance(df: pd.DataFrame, numeric_cols: list):
    """
    Return dict describing all-NaN and single-value numeric columns.
    """
    all_nan, single_val = [], []
    for col in numeric_cols:
        s = pd.to_numeric(df[col], errors="coerce")
        if s.isna().all():
            all_nan.append(col)
        elif s.nunique(dropna=True) <= 1:
            single_val.append(col)
    return {
        "note": (
            "Auto-detected zero-variance columns. Review and update after full analysis. "
            "Single-value columns that are always 0 (e.g. flag fields unused by the "
            "simulation) are listed under single_value."
        ),
        "all_nan": all_nan,
        "single_value": single_val,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Generate WhiffSuite metadata.json from a labeled flow CSV.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--csv",             required=True,
                        help="Path to labeled flow CSV.")
    parser.add_argument("--dataset-id",      required=True,
                        help="Short identifier for this dataset (used in comments).")
    parser.add_argument("--flow-tool",       required=True, choices=["argus", "cicflowmeter"],
                        help="Flow extraction tool that produced the CSV.")
    parser.add_argument("--label-field",     default="label",
                        help="Column name containing the class label.")
    parser.add_argument("--benign-label",    default="benign",
                        help="String value of the benign class in the label column.")
    parser.add_argument("--background-ports", nargs="+", type=int, default=[],
                        help="Known background (benign) destination ports for PortSniff.")
    parser.add_argument("--output",          required=True,
                        help="Output path for metadata.json.")
    parser.add_argument("--sample-rows",     type=int, default=50000,
                        help="Number of rows to sample for type detection (0 = all).")
    parser.add_argument("--comment",         default="",
                        help="Optional description string stored in the metadata comment field.")
    args = parser.parse_args()

    csv_path = Path(args.csv).resolve()
    if not csv_path.exists():
        print(f"ERROR: CSV not found: {csv_path}", file=sys.stderr)
        sys.exit(1)

    schema = SCHEMAS[args.flow_tool]

    # --- Load CSV (sample for speed) ---
    print(f"[*] Loading {csv_path.name} ...")
    nrows = args.sample_rows if args.sample_rows > 0 else None
    df = pd.read_csv(csv_path, low_memory=False, nrows=nrows)
    # Drop stray duplicate-header rows (argus sometimes emits mid-file headers)
    df = df[df[args.label_field] != args.label_field] if args.label_field in df.columns else df
    print(f"    Rows loaded : {len(df):,}")
    print(f"    Columns     : {len(df.columns)}")

    # Verify label field exists
    if args.label_field not in df.columns:
        print(f"ERROR: label field '{args.label_field}' not found in CSV.", file=sys.stderr)
        print(f"  Available: {list(df.columns)}", file=sys.stderr)
        sys.exit(1)

    # --- Label breakdown ---
    label_counts = df[args.label_field].value_counts()
    print(f"[*] Label breakdown:\n{label_counts.to_string()}")

    # --- Detect column types ---
    known_str  = schema["known_string_cols"]
    control    = schema["control_cols"] | {args.label_field}
    numeric_cols, string_cols = detect_column_types(df, known_str, control)
    print(f"[*] Detected {len(numeric_cols)} numeric, {len(string_cols)} string columns")

    # --- Detect zero-variance ---
    print("[*] Detecting zero-variance columns ...")
    zv = detect_zero_variance(df, numeric_cols)
    print(f"    all-NaN: {len(zv['all_nan'])}  single-value: {len(zv['single_value'])}")

    # --- Build metadata ---
    comment = args.comment or (
        f"{args.dataset_id.replace('_',' ')} — {args.flow_tool} flow features, "
        f"labeled with label_flows. {len(df):,} flows (sample), "
        f"{label_counts.get(args.benign_label, '?')} benign / "
        f"{label_counts[label_counts.index != args.benign_label].sum()} malicious."
    )
    # Patch label_field override from CLI
    meta_label_field = args.label_field

    # Build drop_fields: IP, timestamp, and other non-feature string cols
    structural_fields = [
        schema["source_ip_field"],
        schema["destination_ip_field"],
        schema["timestamp_field"],
    ]
    structural_fields = [f for f in structural_fields if f]  # remove None
    # NOTE: do NOT add control_cols (label, attack_type, direction) here.
    # WhiffSuite needs label_field present until splitAndDropLabels(); control
    # columns are listed separately under "control_fields" and stripped at the
    # right point in the pipeline.
    drop_fields = list(dict.fromkeys(structural_fields))

    metadata = {
        "comment": comment,
        "unique_fields": [],
        "numeric_fields": numeric_cols,
        "label_field": meta_label_field,
        "benign_label": args.benign_label,
        "dst_port": schema["dst_port"],
        "backward_packets_field": schema["backward_packets_field"],
        "source_bytes_field": schema["source_bytes_field"],
        "destination_bytes_field": schema["destination_bytes_field"],
        "timestamp_field": schema["timestamp_field"],
        "source_ip_field": schema["source_ip_field"],
        "destination_ip_field": schema["destination_ip_field"],
        "string_fields": string_cols,
        "control_fields": list(schema["control_cols"]),
        "operations": [],
        "background_ports": sorted(args.background_ports),
        "zero_variance_fields": zv,
        "drop_fields": drop_fields,
    }

    # Handle optional timestamp_format
    if schema["timestamp_format"]:
        metadata["timestamp_format"] = schema["timestamp_format"]

    # --- Write output ---
    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(metadata, f, indent=2, default=str)
    print(f"[*] Written → {out_path}")


if __name__ == "__main__":
    main()
