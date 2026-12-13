#!/usr/bin/env python3
"""
encode_dtl.py
-------------
Clean a CICFlowMeter flow CSV into an ML-ready numeric matrix for the DTL
lineage. Unlike the 5G-NIDD lineage, the DTL reference
(cross_dataset_common/combined_flows.csv) is RAW CICFlowMeter output, not a
pre-encoded matrix -- so this script must run on BOTH sides, each separately:

  - the DTL *reference* CIC flows  -> encoded_dtl_reference.csv
  - the *simulated* CIC flows      -> encoded_dtl.csv

Both are projected onto an IDENTICAL fixed feature schema so the columns line
up exactly for within-lineage cross-eval (train on one, test on the other).
There is NO one-hot encoding: CICFlowMeter has no Argus-style State/Flgs string
fields; `protocol` is a numeric IANA value and flag information is already
expressed as counts (syn_flag_cnt, fin_flag_cnt, ...).

Two schemas in one file:
  The DTL reference `combined_flows.csv` concatenates three blocks: benign and
  tcp_flood are snake_case (cols 1-83), while the udp_flood block (~381k rows)
  is in the Title-Case CICFlowMeter format (cols 84-166); its snake_case feature
  cells are empty and its label (`udp_flood`) sits in the snake `label` column.
  Reading only the snake columns would zero the UDP-flood class, so the script
  coalesces per feature: the snake column, and where it is NaN the Title-Case
  equivalent (SNAKE2TITLE). Single-schema files (e.g. the simulated CICFlowMeter
  output) have no Title columns and are unaffected.

Kept:
  - The 79 numeric CICFlowMeter features (full cicflowmeter snake_case set minus
    the three identity columns) + `label` (lowercased).

Removed:
  - Identity / non-feature columns: src_ip, dst_ip, timestamp.
  - Any column outside the canonical schema (incl. the residual Title-Case
    columns once their values have been coalesced in).

Cleaned:
  - +/-Inf (CIC zero-duration artifact in flow_byts_s/flow_pkts_s) -> NaN -> 0.
  - NaN -> 0 (deterministic fill so reference and sim impute identically).
  - All feature columns coerced to numeric.

Usage:
  python3 encode_dtl.py \\
      --flows  .../cross_dataset_common/combined_flows.csv \\
      --output .../encoded_dtl_reference.csv
  python3 encode_dtl.py \\
      --flows  .../upf_flows_cic_labeled.csv \\
      --output .../encoded_dtl.csv
"""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

# Canonical CICFlowMeter feature schema (cicflowmeter-python snake_case set),
# identity columns (src_ip, dst_ip, timestamp) removed. Fixed order so every
# output -- reference or simulated -- has identical columns in identical order.
CIC_FEATURES = [
    "src_port", "dst_port", "protocol", "flow_duration",
    "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean", "fwd_pkt_len_std",
    "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean", "bwd_pkt_len_std",
    "flow_byts_s", "flow_pkts_s",
    "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min",
    "fwd_iat_tot", "fwd_iat_mean", "fwd_iat_std", "fwd_iat_max", "fwd_iat_min",
    "bwd_iat_tot", "bwd_iat_mean", "bwd_iat_std", "bwd_iat_max", "bwd_iat_min",
    "fwd_psh_flags", "bwd_psh_flags", "fwd_urg_flags", "bwd_urg_flags",
    "fwd_header_len", "bwd_header_len", "fwd_pkts_s", "bwd_pkts_s",
    "pkt_len_min", "pkt_len_max", "pkt_len_mean", "pkt_len_std", "pkt_len_var",
    "fin_flag_cnt", "syn_flag_cnt", "rst_flag_cnt", "psh_flag_cnt",
    "ack_flag_cnt", "urg_flag_cnt", "cwr_flag_count", "ece_flag_cnt",
    "down_up_ratio", "pkt_size_avg", "fwd_seg_size_avg", "bwd_seg_size_avg",
    "fwd_byts_b_avg", "fwd_pkts_b_avg", "fwd_blk_rate_avg",
    "bwd_byts_b_avg", "bwd_pkts_b_avg", "bwd_blk_rate_avg",
    "subflow_fwd_pkts", "subflow_fwd_byts", "subflow_bwd_pkts", "subflow_bwd_byts",
    "init_fwd_win_byts", "init_bwd_win_byts", "fwd_act_data_pkts", "fwd_seg_size_min",
    "active_mean", "active_std", "active_max", "active_min",
    "idle_mean", "idle_std", "idle_max", "idle_min",
]
LABEL_COL = "label"
OUTPUT_COLS = CIC_FEATURES + [LABEL_COL]


def pool_dtl(label):
    """--taxonomy dtl: pool the sim's granular label to DTL-IDS-5G's 3-class vocab.
    DTL labels all 8 TCP flag floods as one `tcp_flood`, and its `udp_flood` is a DNS flood
    (port 53) = our `dns_flood`. Pool here (the encode boundary) so EVERY downstream metric
    (JSD/C2ST/ANOVA/cross_eval) reads matching labels; the granular ground truth stays in the
    labeled CSV for per-flag tuning. Non-DTL labels pass through unchanged."""
    l = str(label).strip().lower()
    if l == "benign":                                   return "benign"
    if l == "tcp_flood" or (l.startswith("tcp_") and l.endswith("_flood")): return "tcp_flood"
    if l in ("dns_flood", "ntp_flood", "udp_flood"):    return "udp_flood"
    return l

# snake_case feature -> Title-Case CICFlowMeter equivalent (for coalescing the
# Title-Case udp_flood block of combined_flows.csv). NOTE: 'cwr_flag_count' maps
# to 'CWE Flag Count' (the CICFlowMeter Java mislabel), not 'CWR'.
SNAKE2TITLE = {
    "src_port": "Src Port", "dst_port": "Dst Port", "protocol": "Protocol",
    "flow_duration": "Flow Duration", "tot_fwd_pkts": "Tot Fwd Pkts",
    "tot_bwd_pkts": "Tot Bwd Pkts", "totlen_fwd_pkts": "TotLen Fwd Pkts",
    "totlen_bwd_pkts": "TotLen Bwd Pkts", "fwd_pkt_len_max": "Fwd Pkt Len Max",
    "fwd_pkt_len_min": "Fwd Pkt Len Min", "fwd_pkt_len_mean": "Fwd Pkt Len Mean",
    "fwd_pkt_len_std": "Fwd Pkt Len Std", "bwd_pkt_len_max": "Bwd Pkt Len Max",
    "bwd_pkt_len_min": "Bwd Pkt Len Min", "bwd_pkt_len_mean": "Bwd Pkt Len Mean",
    "bwd_pkt_len_std": "Bwd Pkt Len Std", "flow_byts_s": "Flow Byts/s",
    "flow_pkts_s": "Flow Pkts/s", "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std", "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min", "fwd_iat_tot": "Fwd IAT Tot",
    "fwd_iat_mean": "Fwd IAT Mean", "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max", "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Tot", "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std", "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min", "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags", "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags", "fwd_header_len": "Fwd Header Len",
    "bwd_header_len": "Bwd Header Len", "fwd_pkts_s": "Fwd Pkts/s",
    "bwd_pkts_s": "Bwd Pkts/s", "pkt_len_min": "Pkt Len Min",
    "pkt_len_max": "Pkt Len Max", "pkt_len_mean": "Pkt Len Mean",
    "pkt_len_std": "Pkt Len Std", "pkt_len_var": "Pkt Len Var",
    "fin_flag_cnt": "FIN Flag Cnt", "syn_flag_cnt": "SYN Flag Cnt",
    "rst_flag_cnt": "RST Flag Cnt", "psh_flag_cnt": "PSH Flag Cnt",
    "ack_flag_cnt": "ACK Flag Cnt", "urg_flag_cnt": "URG Flag Cnt",
    "cwr_flag_count": "CWE Flag Count", "ece_flag_cnt": "ECE Flag Cnt",
    "down_up_ratio": "Down/Up Ratio", "pkt_size_avg": "Pkt Size Avg",
    "fwd_seg_size_avg": "Fwd Seg Size Avg", "bwd_seg_size_avg": "Bwd Seg Size Avg",
    "fwd_byts_b_avg": "Fwd Byts/b Avg", "fwd_pkts_b_avg": "Fwd Pkts/b Avg",
    "fwd_blk_rate_avg": "Fwd Blk Rate Avg", "bwd_byts_b_avg": "Bwd Byts/b Avg",
    "bwd_pkts_b_avg": "Bwd Pkts/b Avg", "bwd_blk_rate_avg": "Bwd Blk Rate Avg",
    "subflow_fwd_pkts": "Subflow Fwd Pkts", "subflow_fwd_byts": "Subflow Fwd Byts",
    "subflow_bwd_pkts": "Subflow Bwd Pkts", "subflow_bwd_byts": "Subflow Bwd Byts",
    "init_fwd_win_byts": "Init Fwd Win Byts", "init_bwd_win_byts": "Init Bwd Win Byts",
    "fwd_act_data_pkts": "Fwd Act Data Pkts", "fwd_seg_size_min": "Fwd Seg Size Min",
    "active_mean": "Active Mean", "active_std": "Active Std",
    "active_max": "Active Max", "active_min": "Active Min",
    "idle_mean": "Idle Mean", "idle_std": "Idle Std",
    "idle_max": "Idle Max", "idle_min": "Idle Min",
}


def parse_args():
    p = argparse.ArgumentParser(
        description="Clean CICFlowMeter flows into an ML-ready DTL matrix.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--flows", required=True,
                   help="CICFlowMeter flow CSV (DTL reference OR simulated).")
    p.add_argument("--output", required=True,
                   help="Output CSV path (e.g. encoded_dtl.csv / encoded_dtl_reference.csv).")
    p.add_argument("--label-col", default="label",
                   help="Name of the label column in --flows.")
    p.add_argument("--taxonomy", default="none", choices=["none", "dtl"],
                   help="'dtl' pools the OUTPUT label to DTL's 3-class vocab (tcp_*_flood->tcp_flood, "
                        "dns/ntp/udp->udp_flood) so all downstream metrics match the pooled DTL reference. "
                        "Granular ground truth stays in the labeled CSV.")
    p.add_argument("--chunksize", type=int, default=200_000,
                   help="Rows per processing chunk (combined_flows.csv is multi-GB).")
    return p.parse_args()


def main():
    args = parse_args()
    flows_path = Path(args.flows).resolve()
    out_path = Path(args.output).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)

    src_cols = set(pd.read_csv(flows_path, nrows=0).columns)
    # For each canonical feature, the (snake, Title) source columns present.
    snake_src = {c: (c if c in src_cols else None) for c in CIC_FEATURES}
    title_src = {c: (SNAKE2TITLE[c] if SNAKE2TITLE[c] in src_cols else None)
                 for c in CIC_FEATURES}
    present_snake = [c for c in CIC_FEATURES if snake_src[c]]
    missing = [c for c in CIC_FEATURES if not snake_src[c] and not title_src[c]]
    dual = [c for c in CIC_FEATURES if title_src[c]]
    has_label = args.label_col in src_cols

    usecols = sorted({snake_src[c] for c in CIC_FEATURES if snake_src[c]}
                     | {title_src[c] for c in CIC_FEATURES if title_src[c]}
                     | ({args.label_col} if has_label else set()))

    print(f"Flows            : {flows_path}")
    print(f"Output           : {out_path}")
    print(f"Schema features  : {len(present_snake)}/{len(CIC_FEATURES)} present in snake_case"
          + (f"  (missing -> zero-filled: {missing})" if missing else ""))
    print(f"Dual-schema      : {'YES -> coalescing snake<-Title for ' + str(len(dual)) + ' features' if dual else 'no (single schema)'}")
    print(f"Label column     : {'found' if has_label else 'ABSENT -> empty'}")

    n_rows = 0
    inf_total = 0
    nan_total = 0
    coalesced_total = 0
    wrote_header = False

    with open(out_path, "w", newline="") as out_fh:
        for chunk in pd.read_csv(flows_path, chunksize=args.chunksize,
                                 usecols=usecols, low_memory=False):
            chunk = chunk.dropna(how="all")
            if chunk.empty:
                continue
            n = len(chunk)
            out = pd.DataFrame(index=chunk.index)

            for c in CIC_FEATURES:
                s = (pd.to_numeric(chunk[snake_src[c]], errors="coerce")
                     if snake_src[c] else pd.Series(np.nan, index=chunk.index))
                if title_src[c] is not None:
                    t = pd.to_numeric(chunk[title_src[c]], errors="coerce")
                    fill = s.isna() & t.notna()
                    coalesced_total += int(fill.sum())
                    s = s.where(~fill, t)
                out[c] = s

            feat = out  # all CIC_FEATURES, numeric
            inf_mask = np.isinf(feat.to_numpy(dtype="float64", na_value=np.nan))
            inf_total += int(inf_mask.sum())
            feat = feat.replace([np.inf, -np.inf], np.nan)
            nan_total += int(feat.isna().to_numpy().sum())
            feat = feat.fillna(0)

            if has_label:
                lab = chunk[args.label_col].astype(str).str.strip().str.lower()
                if args.taxonomy == "dtl":
                    lab = lab.map(pool_dtl)
                feat[LABEL_COL] = lab.to_numpy()
            else:
                feat[LABEL_COL] = ""

            feat = feat[OUTPUT_COLS]
            feat.to_csv(out_fh, header=not wrote_header, index=False)
            wrote_header = True
            n_rows += n

    print(f"\nCleaned {n_rows:,} flows -> {out_path}")
    if dual:
        print(f"  Coalesced from Title-Case half: {coalesced_total:,} cell values")
    print(f"  +/-Inf values replaced: {inf_total:,}")
    print(f"  NaN values (incl. ex-Inf) filled with 0: {nan_total:,}")


if __name__ == "__main__":
    main()
