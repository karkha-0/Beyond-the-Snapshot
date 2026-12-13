#!/usr/bin/env python3
"""Derive the CIC-DDoS2019 attack schedule from the official flow CSVs.

For every attack CSV of a capture day: the time window [first, last] of its non-BENIGN rows (time of day, on the
clock of the CSV Timestamp column) and the victim (the most frequent destination address of those rows).

usage: cic2019_schedule.py <CSV-01-12 day folder> <CSV-03-11 day folder> <schedule.json>
       (the folders that hold DrDoS_DNS.csv ... and LDAP.csv ... after unzipping CSV-01-12.zip and CSV-03-11.zip)"""
import glob, json, os, sys
import numpy as np, pandas as pd


def tod(ts):
    s = str(ts).strip().split(' ')[-1]
    try:
        h, m, sec = s.split(':')
        return int(h) * 3600 + int(m) * 60 + float(sec)
    except Exception:
        return np.nan


def day_entries(csvdir):
    entries = []
    for f in sorted(glob.glob(csvdir + "/*.csv")):
        atk = os.path.basename(f)[:-4]
        tmin, tmax, victims = 1e18, -1, {}
        for ch in pd.read_csv(f, usecols=lambda c: c.strip() in ('Timestamp', 'Destination IP', 'Label'),
                              low_memory=False, chunksize=500000):
            ch.columns = [c.strip() for c in ch.columns]
            a = ch[ch['Label'].astype(str).str.upper() != 'BENIGN']
            if len(a) == 0:
                continue
            t = a['Timestamp'].map(tod).dropna()
            if len(t):
                tmin, tmax = min(tmin, t.min()), max(tmax, t.max())
            for v, c in a['Destination IP'].value_counts().head(3).items():
                victims[v] = victims.get(v, 0) + int(c)
        if tmax > 0:
            entries.append({"attack": atk, "t0": tmin, "t1": tmax,
                            "victim": max(victims, key=victims.get) if victims else None})
            print(f"{atk:12s} {tmin / 3600:.2f}h - {tmax / 3600:.2f}h  victim {entries[-1]['victim']}", flush=True)
    return entries


if __name__ == "__main__":
    d0112, d0311, out = sys.argv[1:4]
    sched = {"01-12": day_entries(d0112), "03-11": day_entries(d0311)}
    json.dump(sched, open(out, "w"), indent=1)
