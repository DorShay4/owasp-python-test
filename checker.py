#!/usr/bin/env python3
"""Compare ground-truth.json with benchmark/.hyenas/findings to evaluate detection accuracy."""

import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

# CWE alias mapping: maps tool-reported CWEs to ground-truth CWEs when they
# refer to the same vulnerability class but use different identifiers.
CWE_ALIASES = {
    338: 330,   # Weak PRNG → Weak Randomness
    1004: 614,  # Sensitive Cookie Without HttpOnly → Insecure Cookie
    565: 501,   # Cookie Not Validated → Trust Boundary
    73: 22,     # External Control of File Name → Path Traversal
    95: 94,     # Eval Injection → Code Injection
    776: 611,   # XXE: Recursive Entity Expansion → XXE
    113: 79,    # HTTP Response Splitting → XSS (related injection)
    1275: 601,  # Sensitive Cookie with Improper SameSite → Unchecked Redirect (loose)
}


def load_ground_truth(path):
    with open(path) as f:
        return json.load(f)


def load_findings(findings_dir):
    findings = []
    for fname in sorted(os.listdir(findings_dir)):
        if not fname.endswith(".json"):
            continue
        with open(os.path.join(findings_dir, fname)) as f:
            findings.append(json.load(f))
    return findings


def parse_cwe_id(cwe_str):
    """Extract numeric CWE from strings like 'CWE-94'."""
    return int(cwe_str.replace("CWE-", ""))


def normalize_cwe(cwe_num):
    """Map a reported CWE to the ground-truth CWE via aliases."""
    return CWE_ALIASES.get(cwe_num, cwe_num)


def is_benchmark_file(file_path):
    """Return True if the file is a BenchmarkTest file (not helper/infra code)."""
    return os.path.basename(file_path).startswith("BenchmarkTest")


def extract_test_name(file_path):
    """Extract 'BenchmarkTestXXXXX.py' from paths like 'testcode/BenchmarkTest01188.py'."""
    return os.path.basename(file_path)


def evaluate(ground_truth, findings):
    gt_cwes = {name: entry["cwe"] for name, entry in ground_truth.items()}
    gt_vulns = {name: entry["vulnerability"] for name, entry in ground_truth.items()}

    # Build per-file sets of reported CWEs (both raw and normalized)
    reported_raw = defaultdict(set)    # file → set of raw CWEs
    reported_norm = defaultdict(set)   # file → set of normalized CWEs
    finding_details = defaultdict(list)

    for f in findings:
        if not is_benchmark_file(f["file_path"]):
            continue
        test_name = extract_test_name(f["file_path"])
        raw_cwe = parse_cwe_id(f["cwe_id"])
        norm_cwe = normalize_cwe(raw_cwe)
        reported_raw[test_name].add(raw_cwe)
        reported_norm[test_name].add(norm_cwe)
        finding_details[test_name].append(f)

    # Classify each ground-truth entry
    tp_exact = []   # correct file + exact CWE match
    tp_alias = []   # correct file + CWE match via alias
    tp_file = []    # correct file, wrong CWE
    fn = []         # missed entirely
    fp = []         # findings for files not in ground truth, or wrong CWE

    for test_name, expected_cwe in gt_cwes.items():
        if test_name in reported_raw and expected_cwe in reported_raw[test_name]:
            tp_exact.append(test_name)
        elif test_name in reported_norm and expected_cwe in reported_norm[test_name]:
            tp_alias.append(test_name)
        elif test_name in reported_raw:
            tp_file.append(test_name)
        else:
            fn.append(test_name)

    # False positives: findings whose file is not in ground truth
    for test_name in reported_raw:
        if test_name not in gt_cwes:
            fp.append(test_name)

    return {
        "tp_exact": sorted(tp_exact),
        "tp_alias": sorted(tp_alias),
        "tp_file_only": sorted(tp_file),
        "fn": sorted(fn),
        "fp": sorted(fp),
        "gt_cwes": gt_cwes,
        "gt_vulns": gt_vulns,
        "reported_raw": reported_raw,
        "reported_norm": reported_norm,
        "finding_details": finding_details,
    }


def print_report(results):
    tp_exact = results["tp_exact"]
    tp_alias = results["tp_alias"]
    tp_file = results["tp_file_only"]
    fn = results["fn"]
    fp = results["fp"]
    gt_cwes = results["gt_cwes"]
    gt_vulns = results["gt_vulns"]
    reported_raw = results["reported_raw"]

    total_gt = len(gt_cwes)
    total_findings = sum(len(v) for v in reported_raw.values())
    total_files_with_findings = len(reported_raw)

    tp_all = tp_exact + tp_alias
    tp_count = len(tp_all)
    fn_count = len(fn)
    fp_count = len(fp)

    precision = tp_count / (tp_count + fp_count) if (tp_count + fp_count) > 0 else 0
    recall = tp_count / (tp_count + fn_count) if (tp_count + fn_count) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    print("=" * 70)
    print("OWASP Benchmark Checker — Hyenas Findings vs Ground Truth")
    print("=" * 70)
    print()
    print(f"Ground truth entries:     {total_gt}")
    print(f"Finding files:            {total_files_with_findings}")
    print(f"Total findings:           {total_findings}")
    print()
    print("— Classification (CWE-aware) —")
    print(f"  True Positives (exact CWE):   {len(tp_exact):>5}")
    print(f"  True Positives (alias CWE):   {len(tp_alias):>5}")
    print(f"  File match, wrong CWE:        {len(tp_file):>5}")
    print(f"  False Negatives (missed):     {fn_count:>5}")
    print(f"  False Positives (spurious):   {fp_count:>5}")
    print()
    print("— Metrics (exact + alias as TP) —")
    print(f"  Precision:  {precision:.4f}")
    print(f"  Recall:     {recall:.4f}")
    print(f"  F1 Score:   {f1:.4f}")
    print()

    # Per-vulnerability breakdown
    vuln_tp = Counter()
    vuln_fn = Counter()
    for name in tp_all:
        vuln_tp[gt_vulns[name]] += 1
    for name in fn:
        vuln_fn[gt_vulns[name]] += 1

    # Build vuln→CWE mapping from ground truth
    vuln_to_cwe = {}
    for name, vuln in gt_vulns.items():
        vuln_to_cwe[vuln] = gt_cwes[name]

    all_vulns = sorted(set(list(vuln_tp.keys()) + list(vuln_fn.keys())))
    print("— Per-Vulnerability Breakdown —")
    print(f"  {'Vulnerability':<40} {'CWE':>5} {'TP':>5} {'FN':>5} {'Recall':>8}")
    print(f"  {'-'*40} {'---':>5} {'---':>5} {'---':>5} {'------':>8}")
    for v in all_vulns:
        cwe = vuln_to_cwe.get(v, "?")
        tp_v = vuln_tp.get(v, 0)
        fn_v = vuln_fn.get(v, 0)
        rec = tp_v / (tp_v + fn_v) if (tp_v + fn_v) > 0 else 0
        print(f"  {v:<40} {cwe:>5} {tp_v:>5} {fn_v:>5} {rec:>8.4f}")
    print()

    # Wrong-CWE details
    if tp_file:
        print("— File match but wrong CWE —")
        for name in tp_file:
            expected = gt_cwes[name]
            got = sorted(reported_raw[name])
            print(f"  {name}: expected CWE-{expected}, got CWE-{got}")
        print()

    # False positives
    if fp:
        print("— False Positives (not in ground truth) —")
        for name in fp:
            got = sorted(reported_raw[name])
            print(f"  {name}: CWE-{got}")
        print()


def main():
    repo_root = Path(__file__).resolve().parent
    gt_path = repo_root / "ground-truth.json"
    findings_dir = repo_root / "benchmark" / ".hyenas" / "findings"

    if not gt_path.exists():
        print(f"Error: {gt_path} not found", file=sys.stderr)
        sys.exit(1)
    if not findings_dir.is_dir():
        print(f"Error: {findings_dir} not found", file=sys.stderr)
        sys.exit(1)

    ground_truth = load_ground_truth(gt_path)
    findings = load_findings(findings_dir)
    results = evaluate(ground_truth, findings)
    print_report(results)


if __name__ == "__main__":
    main()
