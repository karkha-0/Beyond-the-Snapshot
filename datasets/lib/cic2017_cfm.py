#!/usr/bin/env python3
"""CIC-IDS2017 slices (slice_cic2017.py) -> CICFlowMeter flows -> encoded on the DTL features.

Classes as in cic2017_argus.py. httpflood and slowratedos keep only the flows of an HTTP connection that was set up
and carried data (TCP, port 80, SYN seen, packets from the server, payload from the client).

usage: cic2017_cfm.py <slices dir> <outdir>
       writes encoded_cic2017_dtl.csv and encoded_cic2017_dtl_filtered.csv
needs: JDK, CFM_HOME set to the CICFlowMeter repository"""
import os, subprocess, sys
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cfm_frame import encode_frame

RUN_CFM = os.path.join(HERE, "run_cicflowmeter_java.sh")
JOBS = [("wed_slowloris.pcap", "slowratedos"), ("wed_slowhttptest.pcap", "slowratedos"),
        ("wed_hulk.pcap", "httpflood"), ("wed_goldeneye.pcap", "httpflood"), ("mon_benign.pcap", "benign")]


def http_filter(e):
    web = (e.dst_port == 80) | (e.src_port == 80)
    return ((e.protocol == 6) & web & (e.syn_flag_cnt > 0) & (e.tot_bwd_pkts > 0) & (e.totlen_fwd_pkts > 0)).to_numpy()


if __name__ == "__main__":
    slices, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    encoded = f"{out}/encoded_cic2017_dtl.csv"
    first = True
    with open(encoded, "w", newline="") as fe:
        for pcap, label in JOBS:
            csv = f"{out}/{pcap}.cfm.csv"
            env = dict(os.environ, TZ="UTC", JAVA_HEAP=os.environ.get("JAVA_HEAP", "10g"), TMPDIR=out)
            subprocess.run(["bash", RUN_CFM, f"{slices}/{pcap}", csv], env=env, check=True, capture_output=True)
            n = 0
            for d in pd.read_csv(csv, chunksize=200_000, low_memory=False):
                d = d.dropna(how="all")
                e = encode_frame(d)
                e["label"] = label
                e["source_pcap"] = pcap
                e.to_csv(fe, header=first, index=False)
                first = False
                n += len(d)
            os.remove(csv)
            print(f"{pcap} {label} flows {n}", flush=True)
    e = pd.read_csv(encoded, low_memory=False)
    keep = (e.label == "benign").to_numpy() | http_filter(e)
    e[keep].to_csv(f"{out}/encoded_cic2017_dtl_filtered.csv", index=False)
    print(e[keep].label.value_counts().to_dict())
