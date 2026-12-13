#!/usr/bin/env python3
"""Label the CIC-DDoS2019 Argus flows and write the table of the classes compared with 5G-NIDD.

A flow gets the attack of a schedule window (cic2019_schedule.py) when it starts inside the window and the
attacker 172.16.0.5 or the window's victim is one of its endpoints; otherwise it is BENIGN. The schedule is on the
clock of the CIC CSVs, Argus prints CET (cic2019_argus_extract.py): the windows are shifted by OFFSET_H.
The UDPLag window is split on the CSV clock (cic2019_relabel_rules.py). Output classes: benign, synflood, udpflood,
udpflood_ampl (TFTP; written to keep the pool draw identical, not used in the pool).

usage: cic2019_argus_label.py <extract outdir> <schedule.json> <labeled.csv>
then:  argus_pool.py <labeled.csv> encoded_cic2019_5gnidd_pool.csv benign,synflood,udpflood"""
import json, os, sys
import numpy as np, pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cic2019_relabel_rules import ATTACKER, relabel

OFFSET_H = {"01-12": 5.0, "03-11": 4.0}
SETB = {"Syn": "synflood", "UDP": "udpflood", "DrDoS_UDP": "udpflood", "DrDoS_SSDP": "udpflood",
        "TFTP": "udpflood_ampl", "BENIGN": "benign"}


def tod(s):
    s = str(s).split(' ')[-1]
    try:
        h, m, sec = s.split(':')
        return int(h) * 3600 + int(m) * 60 + float(sec)
    except Exception:
        return np.nan


def label(d, day, entries):
    off = OFFSET_H[day] * 3600
    t = d["StartTime"].map(tod).to_numpy()
    sa = d["SrcAddr"].astype(str).to_numpy()
    da = d["DstAddr"].astype(str).to_numpy()
    out = np.array(["BENIGN"] * len(d), dtype=object)
    for e in entries:
        vic = str(e["victim"])
        m = (t >= e["t0"] + off) & (t <= e["t1"] + off) & ((sa == ATTACKER) | (da == ATTACKER) | (sa == vic) | (da == vic)) & (out == "BENIGN")
        out[m] = e["attack"]
    return relabel(out, t - off, day)


if __name__ == "__main__":
    ext, sched_file, out = sys.argv[1:4]
    sched = json.load(open(sched_file))
    first, counts = True, {}
    for line in open(f"{ext}/members.txt"):
        day, mem = line.split()
        d = pd.read_csv(f"{ext}/chunks/{day}/{mem}.csv.gz", low_memory=False)
        d["attack_type"] = pd.Series(label(d, day, sched[day]), index=d.index).map(SETB)
        d = d[d["attack_type"].notna()]
        d.to_csv(out, mode="w" if first else "a", header=first, index=False)
        first = False
        for k, v in d["attack_type"].value_counts().items():
            counts[k] = counts.get(k, 0) + int(v)
    print(counts)
