# Test datasets

The two out-of-distribution test sets are built from the public CIC captures, in both flow schemas of the study. The captures are not redistributed here; download them from the Canadian Institute for Cybersecurity and run `test_datasets.ipynb`. The notebook expects the downloads in `data/CIC2017/` and `data/CIC2019/PCAP/01-12/`, `data/CIC2019/PCAP/03-11/`, `data/CIC2019/CSV/` (set `DATA` in the notebook to change this); the scripts it runs are in `../lib/`.

## Sources

| Dataset | Source | Files used |
|---|---|---|
| CIC-IDS2017 | [unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html) | `Monday-WorkingHours.pcap`, `Wednesday-workingHours.pcap` |
| CIC-DDoS2019 | [unb.ca/cic/datasets/ddos-2019.html](https://www.unb.ca/cic/datasets/ddos-2019.html) | `PCAP-01-12_0-0249.zip`, `PCAP-01-12_0250-0499.zip`, `PCAP-01-12_0500-0749.zip`, `PCAP-01-12_0750-0818.zip`, `PCAP-03-11.zip`; `CSV-01-12.zip`, `CSV-03-11.zip` (used only for the attack schedule) |

## How the tables are built

**CIC-IDS2017** (benign, httpflood, slowratedos)
- Monday 13:00-13:30 UTC, all traffic, is the benign slice; its duplicated packets (same length and MD5 within 1 ms) are removed.
- From Wednesday, only the attacker-victim pair 172.16.0.1 <-> 192.168.10.50 is kept, cut at the published attack windows: slowloris and slowhttptest (slowratedos), Hulk and GoldenEye (httpflood).
- Each slice is one class. Attack flows are kept only when they belong to an HTTP connection that was set up and carried data.

**CIC-DDoS2019** (benign, synflood, udpflood)
- The captures record every packet twice, about 1 us apart; duplicates (same length and MD5 within 100 us) are removed before flow extraction.
- The attack schedule (time window and victim per attack) is taken from the official flow CSVs. A flow gets the attack of a window when it starts inside the window and the attacker 172.16.0.5 or the victim is one of its endpoints; otherwise it is benign.
- The UDPLag window overlaps its neighbours: its first part is labeled as the preceding UDP flood, its last part as the SYN flood that follows, and the middle is dropped.
- synflood = Syn; udpflood = UDP, DrDoS_UDP, DrDoS_SSDP.

**Flow extraction and encoding**
- Argus 3.0.8.2 with status interval 5 s, 5G-NIDD column names. A class-balanced pool of at most 32,000 rows per class (seed 0) is encoded on the 91 columns of the 5G-NIDD reference (`../lib/argus_feature_columns.txt`).
- Java CICFlowMeter v4 (flow timeout 120 s, activity timeout 5 s), DTL-IDS-5G column names, encoded on the 79 DTL features. CIC-DDoS2019: at most 300,000 rows per class (seed 0).

## Outputs

| File | Dataset | Schema | Rows | MD5 |
|---|---|---|---|---|
| `encoded_cic2017_5gnidd_pool_filtered.csv` | CIC-IDS2017 | 5G-NIDD (Argus) | 69,478 | `d6d5bccee3c4683fbe27dccb0f9a7555` |
| `encoded_cic2017_dtl_filtered.csv` | CIC-IDS2017 | DTL-IDS-5G (CICFlowMeter) | 201,149 | `5bee7926ccee864f186ffbae563f64af` |
| `encoded_cic2019_5gnidd_pool.csv` | CIC-DDoS2019 | 5G-NIDD (Argus) | 96,000 | `21ca2c61d746c489d67077be42b000d2` |
| `encoded_cic2019_dtl.csv` | CIC-DDoS2019 | DTL-IDS-5G (CICFlowMeter) | 670,166 | `9af841d20c9370af8b9ca3508d98bedc` |

## Requirements

argus and ra 3.0.8.2, tcpdump, editcap/mergecap (Wireshark), unzip, a JDK and the [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) repository (`CFM_HOME`), Python 3 with pandas and numpy. The CIC-DDoS2019 extraction takes several hours and about 25 GB of disk.
