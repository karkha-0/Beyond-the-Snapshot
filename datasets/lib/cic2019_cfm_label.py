#!/usr/bin/env python3
"""Label the CIC-DDoS2019 CICFlowMeter flows, cap each class at 300,000 rows and encode them on the DTL features.

Labeling as in cic2019_argus_label.py; the CFM Timestamp is UTC (cic2019_cfm_extract.py), so the schedule windows
are shifted by OFFSET_UTC_H. Classes: benign, syn_flood (Syn), udp_flood (UDP, DrDoS_UDP, DrDoS_SSDP).
Classes above the cap are reduced to a seeded uniform sample, in a second pass over the same rows.

usage: cic2019_cfm_label.py <extract outdir> <schedule.json> <encoded_cic2019_dtl.csv>"""
import glob, json, os, sys
import numpy as np, pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cic2019_relabel_rules import ATTACKER, relabel
from cfm_frame import encode_frame

OFFSET_UTC_H = {"01-12": 4.0, "03-11": 3.0}
SETB = {"Syn": "syn_flood", "UDP": "udp_flood", "DrDoS_UDP": "udp_flood", "DrDoS_SSDP": "udp_flood", "BENIGN": "benign"}
CAP = 300000
SEED = 0
CHUNK = 500_000


def chunk_files(ext, sched):
    return [(day, f) for day in sorted(sched) for f in sorted(glob.glob(f"{ext}/cfm_chunks/{day}/*.csv.gz"))]


def frames(ext, sched):
    for day, f in chunk_files(ext, sched):
        for d in pd.read_csv(f, chunksize=CHUNK, low_memory=False, encoding="latin-1", encoding_errors="replace"):
            d = d[d["Timestamp"].astype(str) != "Timestamp"]
            ts = pd.to_datetime(d["Timestamp"], format="%d/%m/%Y %I:%M:%S %p", errors="coerce")
            tod = (ts.dt.hour * 3600 + ts.dt.minute * 60 + ts.dt.second).to_numpy(dtype=float)
            sa = d["Src IP"].astype(str).to_numpy()
            da = d["Dst IP"].astype(str).to_numpy()
            out = np.array(["BENIGN"] * len(d), dtype=object)
            off = OFFSET_UTC_H[day] * 3600
            for e in sched[day]:
                vic = str(e["victim"])
                m = (tod >= e["t0"] + off) & (tod <= e["t1"] + off) & ((sa == ATTACKER) | (da == ATTACKER) | (sa == vic) | (da == vic)) & (out == "BENIGN")
                out[m] = e["attack"]
            fine = relabel(out, tod - off, day)
            lab = pd.Series(fine).map(SETB).to_numpy()
            keep = pd.notna(lab)
            d = d[keep].copy()
            d["day"] = day
            d["fine_label"] = fine[keep]
            d["label"] = lab[keep]
            yield d


if __name__ == "__main__":
    ext, sched_file, out = sys.argv[1:4]
    sched = json.load(open(sched_file))
    lab_counts = {}
    for d in frames(ext, sched):
        for k, v in d["label"].value_counts().items():
            lab_counts[k] = lab_counts.get(k, 0) + int(v)
    rng = np.random.default_rng(SEED)
    sel = {}
    for k, n in lab_counts.items():
        mask = np.ones(n, dtype=bool)
        if n > CAP:
            mask[:] = False
            mask[rng.choice(n, CAP, replace=False)] = True
        sel[k] = mask
    pos = {k: 0 for k in lab_counts}
    first, kept = True, {}
    with open(out, "w", newline="") as fe:
        for d in frames(ext, sched):
            km = np.zeros(len(d), dtype=bool)
            labs = d["label"].to_numpy()
            for k in np.unique(labs):
                idx = np.where(labs == k)[0]
                km[idx] = sel[k][pos[k]:pos[k] + len(idx)]
                pos[k] += len(idx)
            d = d[km]
            if d.empty:
                continue
            e = encode_frame(d)
            e["label"] = d["label"].to_numpy()
            e["fine_label"] = d["fine_label"].to_numpy()
            e["day"] = d["day"].to_numpy()
            e.to_csv(fe, header=first, index=False)
            first = False
            for k, v in d["label"].value_counts().items():
                kept[k] = kept.get(k, 0) + int(v)
    print("all", lab_counts, "kept", kept)
