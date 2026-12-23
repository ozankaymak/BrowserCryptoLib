"""Emit the five 1-of-1 series for the manuscript's PGFPlots axis."""
import csv
import sys
from pathlib import Path

series = [
    ("Bicakci", "Bicakci", "bicakci"),
    ("Jarecki", "Jarecki", "depake"),
    ("Acar", "Acar-Cloud", "SPA"),
    ("tSPA", "İşler and Küpçü", "icsler2017threshold"),
    ("Gu", "Gu", "gu2024atpake"),
]
with (Path(sys.argv[1]) / "summary.csv").open(newline="") as f:
    data = {}
    for row in csv.DictReader(f):
        if row["k"] == row["n"] == "1":
            key = (row["scheme"], row["metric"])
            if key in data:
                raise ValueError("Duplicate one-provider entry")
            data[key] = float(row["median_ms"])
for scheme, label, cite in series:
    register = data[scheme, "client_registration"]
    login = data[scheme, "client_authentication"]
    print(r"\addplot coordinates {" +
          f"(Registration,{register:.2f}) (Authentication,{login:.2f})" + "};")
    print(r"\addlegendentry{" + label + r" \cite{" + cite + "}}")
