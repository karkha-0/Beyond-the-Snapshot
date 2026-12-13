#!/usr/bin/env python3
"""Cut the CIC-IDS2017 slices used as test data out of the full-day captures (all times UTC).

Monday (benign): all traffic between 13:00 and 13:30, de-duplicated (editcap -w 0.001: a packet is dropped when its
length and MD5 equal those of a packet seen up to 1 ms earlier; the Wednesday slices have no such duplicates).
Wednesday (DoS): only the attacker-victim pair 172.16.0.1 <-> 192.168.10.50, then one slice per attack,
at the published attack times of CIC-IDS2017:
  wed_slowloris     12:47 - 13:10    slowratedos
  wed_slowhttptest  13:14 - 13:35    slowratedos
  wed_hulk          13:43 - 14:00    httpflood
  wed_goldeneye     14:10 - 14:23    httpflood

usage: slice_cic2017.py <Monday-WorkingHours.pcap> <Wednesday-workingHours.pcap> <outdir>
needs: tcpdump, editcap"""
import os, subprocess, sys

mon, wed, out = sys.argv[1:4]
os.makedirs(out, exist_ok=True)
env = dict(os.environ, TZ="UTC")

def run(cmd):
    print("$", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env)

monday = os.path.join(out, "mon_benign_raw.pcap")
run(["editcap", "-A", "2017-07-03 13:00:00", "-B", "2017-07-03 13:30:00", mon, monday])
run(["editcap", "-w", "0.001", monday, os.path.join(out, "mon_benign.pcap")])
os.remove(monday)

doshosts = os.path.join(out, "wed_doshosts.pcap")
run(["tcpdump", "-r", wed, "-w", doshosts, "host 172.16.0.1 and host 192.168.10.50"])
for name, start, stop in [("wed_slowloris", "12:47:00", "13:10:00"), ("wed_slowhttptest", "13:14:00", "13:35:00"),
                          ("wed_hulk", "13:43:00", "14:00:00"), ("wed_goldeneye", "14:10:00", "14:23:00")]:
    run(["editcap", "-F", "pcap", "-A", f"2017-07-05 {start}", "-B", f"2017-07-05 {stop}", doshosts,
         os.path.join(out, f"{name}.pcap")])
os.remove(doshosts)
