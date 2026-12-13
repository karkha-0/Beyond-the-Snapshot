#!/usr/bin/env python3
"""CIC-IDS2017 slices (slice_cic2017.py) -> Argus flows (5G-NIDD columns) -> encoded test pool.

Each slice holds one class: slowratedos (slowloris, slowhttptest), httpflood (hulk, goldeneye), benign (Monday).
slowratedos keeps only the flows of an HTTP connection that was set up and carried data in at least one direction
(TCP, port 80, SYN-ACK seen, packets from the server, not headers only on both sides).

usage: cic2017_argus.py <slices dir> <outdir>
       writes cic2017_argus_labeled_5gnidd.csv, cic2017_argus_labeled_5gnidd_filtered.csv,
       encoded_cic2017_5gnidd_pool_filtered.csv
needs: argus/ra 3.0.8.2"""
import os, subprocess, sys
import numpy as np, pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from argus_pool import make_pool

RUN_ARGUS = os.path.join(HERE, "run_argus.sh")
TZ = "CET-1CEST,M3.5.0,M10.5.0/3"
JOBS = [("wed_slowloris", "wed", "slowratedos"), ("wed_slowhttptest", "wed", "slowratedos"),
        ("wed_hulk", "wed", "httpflood"), ("wed_goldeneye", "wed", "httpflood"), ("mon_benign", "mon", "benign")]


def slow_filter(d):
    v = pd.DataFrame({c: pd.to_numeric(d[c], errors="coerce").fillna(0.0) for c in ["sMeanPktSz", "dMeanPktSz", "DstPkts", "SynAck"]})
    tcp = d["Proto"].astype(str).str.strip() == "tcp"
    web = (pd.to_numeric(d["Dport"], errors="coerce") == 80) | (pd.to_numeric(d["Sport"], errors="coerce") == 80)
    hdr_src = v.sMeanPktSz <= 74
    hdr_dst = (v.DstPkts == 0) | (v.dMeanPktSz <= 74)
    return (tcp & web & (v.SynAck > 0) & (v.DstPkts > 0) & ~(hdr_src & hdr_dst)).to_numpy()


if __name__ == "__main__":
    slices, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    labeled = f"{out}/cic2017_argus_labeled_5gnidd.csv"
    first = True
    for name, day, label in JOBS:
        acsv = f"{out}/{name}.argus.csv"
        subprocess.run(["bash", RUN_ARGUS, f"{slices}/{name}.pcap", acsv],
                       env=dict(os.environ, SINTERVAL="5", TZ=TZ), check=True, capture_output=True)
        d = pd.read_csv(acsv, low_memory=False)
        d = d[d["StartTime"].astype(str) != "StartTime"].copy()
        d.insert(0, "day", day)
        d["attack_type"] = label
        d.to_csv(labeled, mode="w" if first else "a", header=first, index=False)
        first = False
        os.remove(acsv)
        print(f"{name} {label} flows {len(d)}", flush=True)
    d = pd.read_csv(labeled, dtype=str, low_memory=False, keep_default_na=False)
    keep = (d["attack_type"] != "slowratedos").to_numpy() | slow_filter(d.replace("", np.nan))
    filtered = f"{out}/cic2017_argus_labeled_5gnidd_filtered.csv"
    d[keep].to_csv(filtered, index=False)
    make_pool(filtered, f"{out}/encoded_cic2017_5gnidd_pool_filtered.csv", ["benign", "httpflood", "slowratedos"])
