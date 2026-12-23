"""Export the DiSPP client medians for the two PGFPlots panels."""
import argparse
import csv
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('run', type=Path)
parser.add_argument('--thresholds', action='store_true', help='Export the 2-of-5 and 5-of-10 panel')
args = parser.parse_args()
series = [
    ("Bicakci", "Bicakci", "bicakci"),
    ("Jarecki", "Jarecki", "depake"),
    ("Acar", "Acar-Cloud", "SPA"),
    ("tSPA", "İşler and Küpçü", "icsler2017threshold"),
    ("Gu", "Gu", "gu2024atpake"),
]
data = {}
with (args.run / "summary.csv").open(newline="") as f:
    for row in csv.DictReader(f):
        key = (row["scheme"], int(row["k"]), int(row["n"]), row["metric"])
        if key in data:
            raise ValueError("Duplicate measurement")
        data[key] = float(row["median_ms"])

phases = [("Registration", "client_registration"), ("Authentication", "client_authentication")]
for scheme, label, cite in series:
    if args.thresholds and scheme not in ("tSPA", "Gu"):
        continue
    points = []
    for phase, metric in phases:
        for k, n in ([(2, 5), (5, 10)] if args.thresholds else [(1, 1)]):
            x = f"{phase}{k}" if args.thresholds else phase
            points.append(f"({x},{data[scheme, k, n, metric]:.2f})")
    print(r"\addplot coordinates {" + " ".join(points) + "};")
    if not args.thresholds:
        print(r"\addlegendentry{" + label + r" \cite{" + cite + "}}")
