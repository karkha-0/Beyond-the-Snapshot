#!/usr/bin/env python3
"""Build R1, the 5G-NIDD reference used in the study: the 5G-NIDD `Encoded.csv` without the three
port-scan classes (TCPConnectScan, SYNScan, UDPScan). Every kept line is copied unchanged; the
unnamed index column of the header is named "Unnamed: 0", as pandas writes it.
usage: make_r1_dos_only.py <Encoded.csv> <Encoded_DoS_only.csv>"""
import csv, sys

SCANS = {"TCPConnectScan", "SYNScan", "UDPScan"}

src, dst = sys.argv[1:3]
with open(src, newline="") as fi, open(dst, "w", newline="") as fo:
    header = fi.readline()
    if header.startswith(","):
        header = "Unnamed: 0" + header
    fo.write(header)
    col = next(csv.reader([header])).index("Attack Type")
    kept = dropped = 0
    for line in fi:
        if next(csv.reader([line]))[col] in SCANS:
            dropped += 1
        else:
            fo.write(line); kept += 1
print(f"kept {kept:,} rows, dropped {dropped:,} scan rows")
