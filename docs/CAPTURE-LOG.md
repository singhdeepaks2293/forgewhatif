# Capture log
## M3 import traffic (2026-12-22, VM local)
Symptom/goal: prove §9.4 no-session boundary — import traffic is API-only, serve egress none.
Attempt: `tcpdump -i lo -c 5 port 18745` in VM -> "You don't have permission to perform
this capture on that device (socket: Operation not permitted)". No pcap obtained; NOT claimed.
Substitute evidence (labelled, weaker): dependency test (no device-client crate), OpenAPI
surface test (no push/device route), serve binds 127.0.0.1 only, no outbound connect code path,
E2E import/simulate over loopback HTTP only. Root cause of capture failure: VM lacks
CAP_NET_RAW. Fix/verification owed: repeat capture on owner server during live Molecule
import (M3 live gate), document decoded summary + saved pcap here before claiming capture proof.

## M5 oracle/scale (2026-12-22, VM local)
Goal: §8.3 oracle validation capture where wire behaviour is involved.
Finding: fixture oracle corpus and generated scale snapshot run entirely
in-process; there is no collector/replica/lab wire traffic to capture.
No pcap obtained; capture NOT claimed for M5. Substitute evidence
(labelled): oracle artifact hashes, three-way indictment records,
deterministic soak report hashes, work-bound accounting in report.
Owed: when live ForgeReplica/lab fidelity subset runs (owner say-so +
licence/entitlement stated), capture collector/replica/lab traffic,
document symptom/evidence/root-cause/fix/verification + saved pcap here.
