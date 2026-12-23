"""Independently check a DiSPP results directory from the measured checkout."""
import csv
import hashlib
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1])
env = json.loads((root / "environment.json").read_text())
source = Path(__file__).resolve().parent
for name, expected in env["sourceSHA256"].items():
    path = (source / name).resolve()
    path.relative_to(source.parents[1])
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Source differs from the recorded experiment: {name}")


def read_csv(name):
    with (root / name).open(newline="") as f:
        return list(csv.DictReader(f))


def config(row):
    return row["scheme"], int(row["k"]), int(row["n"])


def check(flag, message):
    if not flag:
        raise ValueError(message)


configs = {(s, 1, 1) for s in ("Acar", "Jarecki", "Bicakci", "tSPA", "Gu")}
configs.update((s, k, n) for s in ("Gu", "tSPA") for k, n in [(2, 5), (5, 10)])
metrics = ["client_registration", "client_retrieval", "client_login", "provider_setup",
           "provider_evaluation", "target_registration", "target_login", "client_authentication"]
rows = read_csv("trials.csv")
groups = defaultdict(list)
rounds = env["rounds"]
seen = set()
slots = set()
for row in rows:
    cfg, index, slot = config(row), int(row["round"]), int(row["slot"])
    check(cfg in configs and 1 <= index <= rounds and 1 <= slot <= len(configs), "Invalid trial")
    check((cfg, index) not in seen and (slot, index) not in slots, "Repeated trial or slot")
    seen.add((cfg, index))
    slots.add((slot, index))
    times = {k: float(row[k + "_ms"]) for k in metrics}
    check(all(math.isfinite(v) and v >= 0 for v in times.values()), "Invalid duration")
    check(times["client_authentication"] == times["client_retrieval"] + times["client_login"],
          "Authentication component mismatch")
    for metric in metrics:
        groups[cfg, metric].append(times[metric])
check(len(rows) == len(configs) * rounds, "Incomplete trials")
summary = read_csv("summary.csv")
for row in summary:
    values = sorted(groups.pop((config(row), row["metric"])))
    check(len(values) == int(row["trials"]) == rounds, "Incorrect trial count")
    for k, value in [("mean", statistics.mean(values)), ("median", statistics.median(values)),
                     ("p95", values[math.ceil(0.95 * rounds) - 1])]:
        check(math.isclose(float(row[k + "_ms"]), value, rel_tol=1e-12), f"Incorrect {k}")
check(not groups, "Incomplete summary")
print(f"Verified sources, {len(rows)} trials and {len(summary)} summary rows.")
