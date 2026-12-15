# Reference datasets (training)

The two real reference datasets are not redistributed here. Download them from their official sources and build the tables used in the study with the scripts in this folder.

## R1: 5G-NIDD

- Source: 5G-NIDD, *A Comprehensive Network Intrusion Detection Dataset Generated over 5G Wireless Network*, Fairdata, DOI [10.23729/e80ac9df-d9fb-47e7-8d0d-01384a415361](https://doi.org/10.23729/e80ac9df-d9fb-47e7-8d0d-01384a415361) (CC BY 4.0).
- File used: `Encoded.zip` -> `Encoded.csv` (MD5 `52761d5c2c133e3c1ee89ed95d0275e0`).
- Build: `python3 make_r1_dos_only.py Encoded.csv Encoded_DoS_only.csv`

  Removes the three port-scan classes (TCPConnectScan, SYNScan, UDPScan) and copies every other line unchanged.
- File used by the audit in `calibration_diversification/`: `BTS1_BTS2_fields_preserved.zip` -> `BTS1_BTS2_fields_preserved.csv` (MD5 `647518874f59149426dae33f213ca32c`), placed in this folder. The notebook derives `BTS1_BTS2_ports_mapped.csv` from it on first run.

| Output | Rows | MD5 |
|---|---|---|
| `Encoded_DoS_only.csv` | 1,159,889 | `b55b82913beeaae7f22deeea630c9819` |

## R2: DTL-IDS-5G

- Source: DTL-IDS-5G dataset 2023, flow files released at [gitlab.com/behnam1394/dtl-ids-5g-dataset-2023](https://gitlab.com/behnam1394/dtl-ids-5g-dataset-2023) (commit `98973dd`).
- Files used: `Benign Traffic/*.csv` (benign), `Attack Traffic/12tcp*.csv` (tcp_flood, the eight TCP flag floods), `Attack Traffic/12udp*.csv` (udp_flood).
- Build: `python3 make_r2_combined.py <release folder> combined_flows.csv encoded_combined_flows.csv`

  Concatenates the flow files with a `label` column, then encodes them with `encode_dtl.py` (79 CICFlowMeter features + label).

| Output | Rows | MD5 |
|---|---|---|
| `encoded_combined_flows.csv` | 5,738,059 | `d04e2e97114e0c789dee93cfa76ca0bb` |

The MD5 of `encoded_combined_flows.csv` can differ with the pandas version: some floating-point values are printed with a different last digit (relative difference below 2e-14); rows, order and header are identical.
