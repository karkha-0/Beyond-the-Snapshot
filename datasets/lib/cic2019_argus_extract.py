#!/usr/bin/env python3
"""CIC-DDoS2019 pcaps -> Argus flows (5G-NIDD columns), one gzipped CSV per pcap member.

The CIC-DDoS2019 captures record every packet twice, about 1 us apart. Each member is first de-duplicated with
editcap -w 0.0001 (a packet is dropped when its length and MD5 equal those of a packet seen up to 100 us earlier),
then run_argus.sh (argus -S 5) runs on the de-duplicated copy. Argus prints times in the TZ below (CET); the
labeling in cic2019_argus_label.py relies on that clock.

usage: cic2019_argus_extract.py <PCAP root> <outdir> [worker_index n_workers]
       <PCAP root> holds 01-12/*.zip (PCAP-01-12_*.zip) and 03-11/*.zip (PCAP-03-11.zip).
       Writes <outdir>/members.txt (processing order) and <outdir>/chunks/<day>/<member>.csv.gz.
       Several workers can run in parallel on the same outdir; finished members are skipped on a rerun.
needs: unzip, editcap, argus/ra 3.0.8.2"""
import glob, os, shutil, subprocess, sys
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_ARGUS = os.path.join(HERE, "run_argus.sh")
TZ = "CET-1CEST,M3.5.0,M10.5.0/3"
DUPWIN = "0.0001"
DAYS = ("01-12", "03-11")


def members(root):
    out = []
    for day in DAYS:
        for zp in sorted(glob.glob(f"{root}/{day}/*.zip")):
            r = subprocess.run(["unzip", "-Z1", zp], capture_output=True, text=True, check=True)
            out += [(day, zp, m) for m in r.stdout.split("\n") if m.strip()]
    return out


def process(day, zp, mem, outdir):
    wd = f"{outdir}/work/{mem}"
    shutil.rmtree(wd, ignore_errors=True)
    os.makedirs(wd)
    subprocess.run(["unzip", "-o", "-j", "-q", zp, mem, "-d", wd], check=True)
    dd = f"{wd}/{mem}.dedup.pcap"
    subprocess.run(["editcap", "-F", "pcap", "-w", DUPWIN, f"{wd}/{mem}", dd], check=True, capture_output=True)
    os.remove(f"{wd}/{mem}")
    acsv = f"{wd}/argus.csv"
    env = dict(os.environ, SINTERVAL="5", TZ=TZ)
    subprocess.run(["bash", RUN_ARGUS, dd, acsv], env=env, check=True, capture_output=True)
    d = pd.read_csv(acsv, low_memory=False)
    d = d[d["StartTime"].astype(str).str.contains(":", na=False)].copy()
    d.insert(0, "day", day)
    cdir = f"{outdir}/chunks/{day}"
    os.makedirs(cdir, exist_ok=True)
    d.to_csv(f"{cdir}/{mem}.csv.gz.tmp", index=False, compression={"method": "gzip", "compresslevel": 1})
    os.replace(f"{cdir}/{mem}.csv.gz.tmp", f"{cdir}/{mem}.csv.gz")
    shutil.rmtree(wd, ignore_errors=True)
    return len(d)


if __name__ == "__main__":
    root, outdir = sys.argv[1], sys.argv[2]
    wi, nw = (int(sys.argv[3]), int(sys.argv[4])) if len(sys.argv) > 4 else (0, 1)
    os.makedirs(outdir, exist_ok=True)
    mems = members(root)
    if wi == 0:
        with open(f"{outdir}/members.txt", "w") as fh:
            fh.writelines(f"{day} {m}\n" for day, _, m in mems)
    for i, (day, zp, mem) in enumerate(mems):
        if i % nw != wi or os.path.exists(f"{outdir}/chunks/{day}/{mem}.csv.gz"):
            continue
        print(f"{day} {mem} flows {process(day, zp, mem, outdir)}", flush=True)
