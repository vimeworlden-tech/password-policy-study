"""Analysis of two public common-password lists.

Usage:  python analyze.py
All files are kept in one folder: the script reads the two .txt lists from the
folder it is in and writes the .csv, .json and .svg results to the same folder.
Only the Python standard library is used.
"""
import csv
import hashlib
import json
import re
import statistics
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT
OUT = ROOT

LISTS = {
    "SecLists-10k": DATA / "10k-most-common.txt",
    "NCSC-100k": DATA / "100k-most-used-passwords-NCSC.txt",
}

KEYBOARD = ["qwerty", "asdf", "zxcv", "1234", "4321", "qazwsx", "1q2w3e", "abc123", "abcd"]
WORDS = ["password", "pass", "love", "admin", "welcome", "monkey", "dragon", "letmein", "football"]


def load(path):
    seen, out = set(), []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            pw = line.rstrip("\r\n")
            if pw and pw not in seen:
                seen.add(pw)
                out.append(pw)
    return out


def classes(pw):
    return {
        "lower": bool(re.search(r"[a-z]", pw)),
        "upper": bool(re.search(r"[A-Z]", pw)),
        "digit": bool(re.search(r"[0-9]", pw)),
        "symbol": bool(re.search(r"[^a-zA-Z0-9]", pw)),
    }


def composition(pw):
    c = classes(pw)
    n = sum(c.values())
    if n == 1:
        if c["digit"]:
            return "digits only"
        if c["lower"]:
            return "lowercase only"
        if c["upper"]:
            return "uppercase only"
        return "symbols only"
    if n == 2 and c["lower"] and c["digit"]:
        return "lowercase + digits"
    return "other mixes (2+ classes)" if n == 2 else "3-4 classes"


def policies(pw, blocklist):
    c = classes(pw)
    n = sum(c.values())
    return {
        "P1: length >= 8": len(pw) >= 8,
        "P2: length >= 8 and 3+ classes": len(pw) >= 8 and n >= 3,
        "P3: length >= 12": len(pw) >= 12,
        "P4: length >= 8 and not in blocklist": len(pw) >= 8 and pw not in blocklist,
    }


def patterns(pw):
    low = pw.lower()
    return {
        "keyboard / sequence": any(k in low for k in KEYBOARD),
        "common word": any(w in low for w in WORDS),
        "ends with year 1950-2029": bool(re.search(r"(19[5-9][0-9]|20[0-2][0-9])$", pw)),
        "ends with digits (letters first)": bool(re.match(r"^[A-Za-z]+[0-9]+$", pw)),
        "single repeated char": len(set(pw)) == 1,
    }


def pct(a, b):
    return round(100.0 * a / b, 2) if b else 0.0


def bar_svg(path, title, labels, series, unit="%"):
    """Very small grouped horizontal bar chart in SVG (no external libraries)."""
    colors = ["#4C72B0", "#DD8452"]
    names = list(series)
    row_h, gap, left, width = 16, 10, 230, 330
    height = 40 + len(labels) * (row_h * len(names) + gap) + 30
    vmax = max(max(v) for v in series.values()) or 1
    vmax = 100 if unit == "%" else vmax
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{left + width + 70}" height="{height}" '
         f'font-family="Times New Roman" font-size="12">',
         f'<rect width="100%" height="100%" fill="white"/>',
         f'<text x="10" y="20" font-size="14" font-weight="bold">{title}</text>']
    y = 40
    for i, lab in enumerate(labels):
        s.append(f'<text x="{left - 8}" y="{y + row_h * len(names) / 2 + 4}" text-anchor="end">{lab}</text>')
        for j, n in enumerate(names):
            v = series[n][i]
            w = width * v / vmax
            s.append(f'<rect x="{left}" y="{y}" width="{w:.1f}" height="{row_h - 2}" fill="{colors[j]}"/>')
            s.append(f'<text x="{left + w + 4:.1f}" y="{y + row_h - 5}">{v:g}{unit}</text>')
            y += row_h
        y += gap
    lx = left
    for j, n in enumerate(names):
        s.append(f'<rect x="{lx}" y="{y + 5}" width="12" height="12" fill="{colors[j]}"/>')
        s.append(f'<text x="{lx + 16}" y="{y + 15}">{n}</text>')
        lx += 140
    s.append("</svg>")
    path.write_text("\n".join(s), encoding="utf-8")


def main():
    data = {name: load(p) for name, p in LISTS.items()}
    blocklist = set(data["SecLists-10k"])
    summary = {"files": {}, "lists": {}}

    for name, p in LISTS.items():
        summary["files"][name] = {
            "file": p.name,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "unique_entries": len(data[name]),
        }

    for name, pws in data.items():
        n = len(pws)
        lens = [len(p) for p in pws]
        comp = Counter(composition(p) for p in pws)
        pol = Counter()
        pat = Counter()
        for pw in pws:
            for k, v in policies(pw, blocklist).items():
                pol[k] += v
            for k, v in patterns(pw).items():
                pat[k] += v
        len_hist = Counter(min(l, 16) for l in lens)
        summary["lists"][name] = {
            "n": n,
            "length_mean": round(statistics.mean(lens), 2),
            "length_median": statistics.median(lens),
            "length_share_lt8": pct(sum(l < 8 for l in lens), n),
            "length_hist_(16=16+)": {str(k): len_hist[k] for k in sorted(len_hist)},
            "composition_pct": {k: pct(v, n) for k, v in comp.most_common()},
            "policy_pass_pct": {k: pct(v, n) for k, v in pol.items()},
            "pattern_pct": {k: pct(v, n) for k, v in pat.items()},
        }

    # Rank effect inside the 10k list: do lower-ranked (rarer) passwords get longer?
    tenk = data["SecLists-10k"]
    buckets = [(0, 100), (100, 1000), (1000, 5000), (5000, len(tenk))]
    summary["rank_buckets_10k"] = [
        {
            "ranks": f"{a + 1}-{b}",
            "mean_length": round(statistics.mean(len(p) for p in tenk[a:b]), 2),
            "pass_P1_pct": pct(sum(len(p) >= 8 for p in tenk[a:b]), b - a),
        }
        for a, b in buckets
    ]

    # Overlap: how many NCSC entries that pass P1 are caught by the 10k blocklist
    ncsc = data["NCSC-100k"]
    p1 = [p for p in ncsc if len(p) >= 8]
    summary["ncsc_P1_count"] = len(p1)
    summary["ncsc_P1_caught_by_10k_blocklist_pct"] = pct(sum(p in blocklist for p in p1), len(p1))
    summary["ncsc_P1_shape_pct"] = {
        "digits only": pct(sum(p.isdigit() for p in p1), len(p1)),
        "letters only": pct(sum(p.isalpha() for p in p1), len(p1)),
        "letters then digits": pct(sum(bool(re.match(r"^[A-Za-z]+[0-9]+$", p)) for p in p1), len(p1)),
    }

    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    with open(OUT / "policy_pass_rates.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["policy"] + list(data))
        for k in summary["lists"]["SecLists-10k"]["policy_pass_pct"]:
            w.writerow([k] + [summary["lists"][n]["policy_pass_pct"][k] for n in data])

    with open(OUT / "per_password_10k.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["rank", "length", "composition", "P1", "P2", "P3"])
        for i, pw in enumerate(tenk, 1):
            pol = policies(pw, set())
            w.writerow([i, len(pw), composition(pw), int(pol["P1: length >= 8"]),
                        int(pol["P2: length >= 8 and 3+ classes"]), int(pol["P3: length >= 12"])])

    names = list(data)
    pol_keys = list(summary["lists"][names[0]]["policy_pass_pct"])
    bar_svg(OUT / "fig1_policy_pass.svg", "Figure 1. Share of list entries accepted by each policy",
            pol_keys, {n: [summary["lists"][n]["policy_pass_pct"][k] for k in pol_keys] for n in names})
    comp_keys = ["digits only", "lowercase only", "lowercase + digits", "other mixes (2+ classes)",
                 "3-4 classes", "uppercase only", "symbols only"]
    bar_svg(OUT / "fig2_composition.svg", "Figure 2. Character composition of list entries",
            comp_keys, {n: [summary["lists"][n]["composition_pct"].get(k, 0.0) for k in comp_keys] for n in names})
    pat_keys = list(summary["lists"][names[0]]["pattern_pct"])
    bar_svg(OUT / "fig3_patterns.svg", "Figure 3. Share of entries matching simple patterns",
            pat_keys, {n: [summary["lists"][n]["pattern_pct"][k] for k in pat_keys] for n in names})

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
