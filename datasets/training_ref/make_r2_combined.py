#!/usr/bin/env python3
"""Build R2, the DTL-IDS-5G reference used in the study, from the released CICFlowMeter flow files.
All flow files of the release are concatenated into one table with a `label` column:
  Benign Traffic/*.csv          -> benign
  Attack Traffic/12tcp*.csv     -> tcp_flood   (the eight TCP flag floods)
  Attack Traffic/12udp*.csv     -> udp_flood
The table is then encoded with encode_dtl.py (79 CICFlowMeter features + label).
usage: make_r2_combined.py <DTL-IDS-5G release folder> <combined_flows.csv> <encoded_combined_flows.csv>"""
import csv, glob, os, subprocess, sys

rel, combined, encoded = sys.argv[1:4]
groups = [("Benign Traffic/*.csv", "benign"), ("Attack Traffic/12tcp*.csv", "tcp_flood"), ("Attack Traffic/12udp*.csv", "udp_flood")]
header = None
with open(combined, "w", newline="") as fo:
    w = csv.writer(fo)
    for pattern, label in groups:
        for f in sorted(glob.glob(os.path.join(rel, pattern))):
            with open(f, newline="", encoding="latin-1") as fi:
                r = csv.reader(fi)
                h = next(r)
                if header is None:
                    header = h; w.writerow(h + ["label"])
                assert h == header, f
                n = 0
                for row in r:
                    if row and row != header:
                        w.writerow(row + [label]); n += 1
            print(f"{os.path.basename(f)}: {n:,} {label}")
lib = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib")
subprocess.run([sys.executable, os.path.join(lib, "encode_dtl.py"), "--flows", combined, "--output", encoded,
                "--label-col", "label", "--taxonomy", "none"], check=True)
