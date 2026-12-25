#!/usr/bin/env bash
# Extract flows from every PCAP variant with the official CICFlowMeter
# (commit 98a5ebad, CICFlowMeterV3-0.0.4). Expects in/{orig,wire,payload}/*.pcap.
# JNETPCAP_LIB: folder with the jNetPcap native library; CFM_JAR: the CICFlowMeter jar.
set -euo pipefail
: "${JNETPCAP_LIB:?set JNETPCAP_LIB}" "${CFM_JAR:?set CFM_JAR}"
export LD_LIBRARY_PATH="$JNETPCAP_LIB"
for v in orig wire payload; do
  mkdir -p "flows/$v"
  for f in in/"$v"/*.pcap; do
    java -Djava.library.path="$JNETPCAP_LIB" -cp "$CFM_JAR" cic.cs.unb.ca.ifm.Cmd "$f" "flows/$v/"
    echo "$v $(basename "$f") done"
  done
done
