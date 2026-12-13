#!/usr/bin/env python3
"""CIC-DDoS2019 pcaps -> CICFlowMeter flows (DTL-IDS-5G columns), one gzipped CSV per group of 5 pcap members.

Each member is de-duplicated as in cic2019_argus_extract.py (editcap -w 0.0001); the de-duplicated members of a
group are concatenated (mergecap -a) and run through run_cicflowmeter_java.sh with TZ=UTC, so the Timestamp
column is UTC (cic2019_cfm_label.py relies on that clock).

usage: cic2019_cfm_extract.py <PCAP root> <outdir>
       <PCAP root> holds 01-12/*.zip and 03-11/*.zip; writes <outdir>/cfm_chunks/<day>/<group>.csv.gz.
       Finished groups are skipped on a rerun.
needs: unzip, editcap, mergecap, JDK, CFM_HOME set to the CICFlowMeter repository"""
import glob, os, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_CFM = os.path.join(HERE, "run_cicflowmeter_java.sh")
DUPWIN = "0.0001"
GROUP = 5
DAYS = ("01-12", "03-11")

if __name__ == "__main__":
    root, outdir = sys.argv[1], sys.argv[2]
    work = f"{outdir}/work"
    for day in DAYS:
        os.makedirs(f"{outdir}/cfm_chunks/{day}", exist_ok=True)
        for zp in sorted(glob.glob(f"{root}/{day}/*.zip")):
            r = subprocess.run(["unzip", "-Z1", zp], capture_output=True, text=True, check=True)
            mems = [m for m in r.stdout.split("\n") if m.strip()]
            for i in range(0, len(mems), GROUP):
                grp = mems[i:i + GROUP]
                gname = grp[0] if len(grp) == 1 else f"{grp[0]}__{grp[-1].rsplit('_', 1)[-1]}"
                gcsv = f"{outdir}/cfm_chunks/{day}/{gname}.csv"
                if os.path.exists(gcsv + ".gz"):
                    continue
                shutil.rmtree(work, ignore_errors=True)
                os.makedirs(work)
                paths = []
                for m in grp:
                    subprocess.run(["unzip", "-o", "-j", "-q", zp, m, "-d", work], check=True)
                    subprocess.run(["editcap", "-F", "pcap", "-w", DUPWIN, f"{work}/{m}", f"{work}/{m}.pcap"],
                                   check=True, capture_output=True)
                    os.remove(f"{work}/{m}")
                    paths.append(f"{work}/{m}.pcap")
                merged = f"{work}/{gname}.merged.pcap"
                subprocess.run(["mergecap", "-a", "-F", "pcap", "-w", merged, *paths], check=True)
                env = dict(os.environ, TZ="UTC", JAVA_HEAP=os.environ.get("JAVA_HEAP", "8g"), TMPDIR=work)
                subprocess.run(["bash", RUN_CFM, merged, gcsv], env=env, check=True, capture_output=True)
                subprocess.run(["gzip", "-1", "-f", gcsv], check=True)
                print(f"{day} {gname}", flush=True)
    shutil.rmtree(work, ignore_errors=True)
