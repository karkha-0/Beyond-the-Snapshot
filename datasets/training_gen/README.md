# Generated datasets (training)

The generated datasets are hosted on Zenodo:

**DOI: [10.5281/zenodo.25162957](https://doi.org/10.5281/zenodo.25162957)**

Each file is a gzip-compressed encoded flow table: one row per flow, the numeric and one-hot features of the reference schema, and the class labels. `manifest.tsv` in this folder lists the number of rows, the uncompressed size, and the MD5 checksums of the uncompressed and compressed files.

| File | Dataset | Schema | Simulation configuration | Rows |
|---|---|---|---|---|
| `D1_5gnidd_v3.1_encoded.csv.gz` | D1 | 5G-NIDD (Argus) | `TC-003a-5GNIDD.ini` `DDoS-5GNIDD-Faithful-v3-1` | 1,466,091 |
| `D1_seed2_5gnidd_v3.1_encoded.csv.gz` | D1, second simulation seed | 5G-NIDD (Argus) | `TC-003a-5GNIDD.ini` `DDoS-5GNIDD-Faithful-v3-1-seed2` | 1,471,734 |
| `explainer_plus_5gnidd_v4.1_encoded.csv.gz` | explainer+ | 5G-NIDD (Argus) | `TC-003a-5GNIDD.ini` `DDoS-5GNIDD-Faithful-v4-1` | 1,468,313 |
| `D2_dtl_v3_encoded.csv.gz` | D2 | DTL-IDS-5G (CICFlowMeter) | `TC-003a-DTL.ini` `DDoS-DTL-Faithful-v3` | 5,490,589 |
| `Dplus_argus_encoded.csv.gz` | D+ | 5G-NIDD (Argus) | see below | 1,064,641 |
| `Dplus_cic_encoded.csv.gz` | D+ | DTL-IDS-5G (CICFlowMeter) | see below | 442,711 |

The simulation configurations are in `simulator_configuration/`.

## How the tables were produced

- **D1, D1 second seed, explainer+**: the run's packet capture is converted to a labeled packet table, turned into Argus flows (status interval 5 s), labeled from the packet table, and encoded onto the columns of the 5G-NIDD reference (`Encoded_DoS_only.csv`).
- **D2**: the same steps with Java CICFlowMeter (600 s capture chunks) and the DTL-IDS-5G feature set. Two malformed rows of the extraction output are removed.
- **D+**: the union of the generated 5G-NIDD run `DDoS-5GNIDD-Faithful-v3-2` and the D2 run, each extracted in both schemas and drawn per class to the class counts of the combined run, plus all spreading-profile rows of the combined run `DDoS-Combined-Faithful-v3-2-Coverage` (`TC-003a-Combined.ini`), whose flows are labeled by UE address. In the Argus tables the ToS and DSCP fields are reset, because the simulator uses the ToS byte as a class marker.

Raw packet captures and the labeled flow tables are not included because of their size.

## License

CC BY 4.0. The tables contain only simulated traffic; no records from the reference datasets are included.
