#!/usr/bin/env python3
"""Draw a class-balanced pool from a labeled Argus test table and encode it on the 5G-NIDD reference columns.

Per class at most 32,000 rows (4 x 8,000): a streaming pre-draw keeps each row with probability
min(1, 1.1 * 32,000 / class total), then a seeded sample of 32,000 per class. Encoding: the numeric reference
columns are passed through, Proto and State become the reference one-hot columns (encode_5gnidd.build_value_mapper),
every other reference column is 0. The reference columns are listed in argus_feature_columns.txt.

usage: argus_pool.py <labeled.csv> <encoded_pool.csv> <class,class,...>"""
import os, sys
import numpy as np, pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import encode_5gnidd as enc5

RANDOM_STATE = 0
POOL_CAP = 4 * 8000


def feature_cols():
    with open(os.path.join(HERE, "argus_feature_columns.txt")) as fh:
        return [line.rstrip("\n") for line in fh if line.rstrip("\n")]


def class_totals(csv, classes):
    tot = {c: 0 for c in classes}
    for ch in pd.read_csv(csv, usecols=["attack_type"], dtype=str, chunksize=2_000_000):
        for k, v in ch["attack_type"].value_counts().items():
            if k in tot:
                tot[k] += int(v)
    return tot


def draw_pool(csv, classes, totals, fc):
    cols = set(pd.read_csv(csv, nrows=0, encoding="latin-1").columns)
    use = sorted({c for c in set(fc) if c in cols} | {"Proto", "State", "attack_type"})
    rng = np.random.RandomState(RANDOM_STATE)
    keep = {cl: min(1.0, 1.1 * POOL_CAP / tot) for cl, tot in totals.items()}
    parts = {cl: [] for cl in classes}
    cnt = {cl: 0 for cl in classes}
    for ch in pd.read_csv(csv, usecols=use, dtype=str, low_memory=False, encoding="latin-1", chunksize=1_000_000):
        ch = ch[ch["attack_type"].notna()].copy()
        ch["cls"] = ch["attack_type"]
        ch = ch[ch["cls"].isin(classes)]
        for cl, g in ch.groupby("cls"):
            if cnt[cl] >= POOL_CAP:
                continue
            k = g[rng.random(len(g)) < keep[cl]]
            parts[cl].append(k)
            cnt[cl] += len(k)
        if all(cnt[cl] >= POOL_CAP for cl in classes):
            break
    return pd.concat([pd.concat(parts[cl]).sample(min(POOL_CAP, cnt[cl]), random_state=RANDOM_STATE)
                      for cl in classes]).reset_index(drop=True)


def encode_pool(pool, fc):
    need = sorted(set(fc))
    vmap = enc5.build_value_mapper(set(fc))
    E = pd.DataFrame(0.0, index=range(len(pool)), columns=need)
    for c in need:
        if c in pool.columns:
            E[c] = pd.to_numeric(pool[c].to_numpy(), errors="coerce")
    for src in ("Proto", "State"):
        cn = pool[src].map(vmap[src])
        for name in pd.unique(cn.dropna()):
            if name in E.columns:
                E.loc[(cn == name).to_numpy(), name] = 1.0
    E["cls"] = pool["cls"].to_numpy()
    return E


def make_pool(labeled_csv, out_csv, classes):
    fc = feature_cols()
    totals = class_totals(labeled_csv, classes)
    pool = draw_pool(labeled_csv, classes, totals, fc)
    encode_pool(pool, fc).to_csv(out_csv, index=False)
    print("class totals", totals, "pool", pool["cls"].value_counts().to_dict(), flush=True)


if __name__ == "__main__":
    make_pool(sys.argv[1], sys.argv[2], sys.argv[3].split(","))
