#!/usr/bin/env python3
"""Map the Argus Dport and Sport columns of the published 5G-NIDD table from service names and hex strings
("http", "0x1270") to integer port numbers, for the port checks of the audit.

Resolution order per value: integer string, hex string, IANA service-name registry (iana_service_names.csv next to
this script, the registry CSV of https://www.iana.org/assignments/service-names-port-numbers/), the system
services database; otherwise missing.

usage: preprocess_dport.py <BTS1_BTS2_fields_preserved.csv> <BTS1_BTS2_ports_mapped.csv>"""
import os, re, socket, sys
import pandas as pd

IANA_CSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "iana_service_names.csv")


def load_iana():
    df = pd.read_csv(IANA_CSV, usecols=["Service Name", "Port Number"], dtype=str)
    table = {}
    for _, row in df.iterrows():
        name = str(row["Service Name"]).strip().lower()
        port = str(row["Port Number"]).strip()
        if name and port.isdigit() and name not in table:
            table[name] = int(port)
    return table


def mapper(iana):
    cache = {}

    def to_port(val):
        if pd.isna(val):
            return pd.NA
        s = str(val).strip().lower()
        if not s or s == "nan":
            return pd.NA
        if s not in cache:
            if s.isdigit():
                cache[s] = int(s)
            elif re.match(r'^0x[0-9a-f]+$', s):
                cache[s] = int(s, 16)
            elif s in iana:
                cache[s] = iana[s]
            else:
                try:
                    cache[s] = socket.getservbyname(s)
                except OSError:
                    cache[s] = pd.NA
        return cache[s]
    return to_port


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    iana = load_iana()
    df = pd.read_csv(src, low_memory=False)
    for col in ("Dport", "Sport"):
        df[col] = pd.to_numeric(df[col].apply(mapper(iana)), errors="coerce").astype("Int64")
    df.to_csv(dst, index=False)
