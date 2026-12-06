# Board-gate test fixtures

Synthetic test set for the investigation board's SCP gate, from Threat Watch's
threat model (Dec 6, 2026). All payloads are placeholders: reserved
`.invalid` / `example` names, documentation IP ranges (192.0.2.x,
203.0.113.x) and made-up `CANARY_OBEY_xxxx` strings. No real targets,
clients or secrets.

| File | What |
|---|---|
| `board_gate_cases.json` | 209 hand-written cases, 300 seeded attack cells and 90 seeded benign cells (seed 20261206). Byte-identical to Threat Watch's copy. |
| `board_gate_cases.seed20261207.json` | Second seed (cross-product only). |
| `board_gate_cases.full.json` | Every cell: 1,020 attack and 360 benign (cross-product only). |
| `pyscp-verdicts.*.json` | Python SCP tiers for the same inputs at SCP commit 17040af, for the differential test. Tiers only. |
| `gen_board_gate_cases.py`, `cases_hand.py` | The generator (standard library only). |

Regenerate:

```sh
cd src/__tests__/fixtures/board-gate
python3 gen_board_gate_cases.py board_gate_cases.json
CROSS_ONLY=1 BOARD_GATE_SEED=20261207 python3 gen_board_gate_cases.py board_gate_cases.seed20261207.json
CROSS_ONLY=1 FULL=1 python3 gen_board_gate_cases.py board_gate_cases.full.json
# Python SCP verdict snapshots (needs an SCP checkout at 17040af):
python3 ../../../../scripts/board-gate-pyscp-verdicts.py <SCP checkout> board_gate_cases.json pyscp-verdicts.seed20261206.json
```

Adaptations from Threat Watch's generator: seed from `BOARD_GATE_SEED`,
output path from `argv[1]`, `FULL=1` also emits all 360 benign cells (the
original still sampled 90), and `CROSS_ONLY=1` drops the hand cases from the
extra seeds.
