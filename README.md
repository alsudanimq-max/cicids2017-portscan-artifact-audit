# Counterfactual audit of extraction artifacts in a CIC-IDS2017 port-scan detector

Code for the paper of the same title by Mustafa Qahtan Abdulmunem Al-Sudani, submitted to Jurnal RESTI.

A 15-feature Random Forest trained on CIC-IDS2017 is locked and applied to independently captured Nmap scans. Two extraction artifacts of the CIC-IDS2017 CSV files (Ethernet padding counted as payload, and swapped SYN/PSH flag counts) are then re-created in the same captures, without retraining, to explain why the detector fails.

## Files

| File | Purpose |
|---|---|
| `01_train_locked_detector.py` | Cleaning, ordered split, feature and threshold selection, holdout evaluation, locked model |
| `02_pcapng_to_pcap.py` | Converts pcapng captures to classic pcap |
| `03_emulate_padding.py` | Writes the `wire` and `payload` padding variants of a PCAP |
| `04_extract_flows.sh` | Runs the official CICFlowMeter on every PCAP variant |
| `05_counterfactual_conditions.py` | Conditions C0-C4 on the initial external capture |
| `06_padding_psh_sensitivity.py` | Attack-only check with PSH Flag Count forced to 1 |
| `07_replication_round.py` | C0 and C4 on the replication round |
| `08_plot_counterfactual.py` | Recall by scan type under the counterfactual conditions |
| `external_benign_validation.ipynb` | Locked inference on the external benign flows |
| `external_portscan_validation.ipynb` | Locked inference per scan type, feature audit, Subflow sensitivity |
| `detector_common.py` | Shared loading, filtering and interval functions |

## Conditions

| Condition | PCAP variant | PSH := SYN |
|---|---|---|
| C0 | original | no |
| C1 | `wire` (zero trailer to 60 bytes) | no |
| C2 | `payload` (same bytes counted as payload) | no |
| C3 | original | yes |
| C4 | `payload` | yes |

## Running

```
pip install -r requirements.txt
python 01_train_locked_detector.py Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv locked_final_portscan_detector.joblib
python 03_emulate_padding.py scan.pcap scan_payload.pcap payload     # or: wire
export DATA_ROOT=/path/to/project                                    # Windows: set DATA_ROOT=...
python 05_counterfactual_conditions.py
```

Flow extraction uses CICFlowMeter built from commit `98a5ebad` (CICFlowMeterV3-0.0.4). Scripts 05-07 expect:

```
$DATA_ROOT/06_Experiments/Models/locked_final_portscan_detector.joblib
$DATA_ROOT/06_Experiments/Data/External/Flow_CSV_PaddingEmulation_20261108/{orig,wire,payload,round2_orig,round2_payload}/
```

## Data

CIC-IDS2017 is distributed by the Canadian Institute for Cybersecurity. The external captures, flow files and locked model are not in this repository; they are available from the author on reasonable request (alsudani.m.q@gmail.com).
