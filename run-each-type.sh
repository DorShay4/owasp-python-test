#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# Two smallest and two biggest files per vulnerability category
FILES=(
  # Code Injection (CWE-94): 53 files
  BenchmarkTest00073.py
  BenchmarkTest00074.py
  BenchmarkTest01167.py
  BenchmarkTest01188.py

  # Command Injection (CWE-78): 20 files
  BenchmarkTest00165.py
  BenchmarkTest00166.py
  BenchmarkTest01173.py
  BenchmarkTest01191.py

  # Insecure Cookie (CWE-614): 39 files
  BenchmarkTest00064.py
  BenchmarkTest00065.py
  BenchmarkTest01187.py
  BenchmarkTest01207.py

  # Insecure Deserialization (CWE-502): 54 files
  BenchmarkTest00078.py
  BenchmarkTest00079.py
  BenchmarkTest01228.py
  BenchmarkTest01230.py

  # LDAP Injection (CWE-90): 29 files
  BenchmarkTest00076.py
  BenchmarkTest00077.py
  BenchmarkTest01193.py
  BenchmarkTest01200.py

  # Path Traversal (CWE-22): 168 files
  BenchmarkTest00001.py
  BenchmarkTest00002.py
  BenchmarkTest01221.py
  BenchmarkTest01222.py

  # SQL Injection (CWE-89): 16 files
  BenchmarkTest00011.py
  BenchmarkTest00012.py
  BenchmarkTest01203.py
  BenchmarkTest01229.py

  # Trust Boundary (CWE-501): 37 files
  BenchmarkTest00070.py
  BenchmarkTest00071.py
  BenchmarkTest01162.py
  BenchmarkTest01163.py

  # Unchecked Redirect (CWE-601): 34 files
  BenchmarkTest00067.py
  BenchmarkTest00068.py
  BenchmarkTest01208.py
  BenchmarkTest01209.py

  # Weak Hashing Algorithm (CWE-328): 151 files
  BenchmarkTest00054.py
  BenchmarkTest00055.py
  BenchmarkTest01206.py
  BenchmarkTest01227.py

  # Weak Randomness (CWE-330): 326 files
  BenchmarkTest00025.py
  BenchmarkTest00026.py
  BenchmarkTest01215.py
  BenchmarkTest01219.py

  # XML eXternal Entity Injection (CWE-611): 28 files
  BenchmarkTest00017.py
  BenchmarkTest00204.py
  BenchmarkTest01211.py
  BenchmarkTest01212.py

  # XPath Injection (CWE-643): 186 files
  BenchmarkTest00013.py
  BenchmarkTest00014.py
  BenchmarkTest01225.py
  BenchmarkTest01226.py

  # XSS (Cross-Site Scripting) (CWE-79): 89 files
  BenchmarkTest00082.py
  BenchmarkTest00083.py
  BenchmarkTest01223.py
  BenchmarkTest01224.py
)

cd benchmark

FILE_ARGS=()
for FILE in "${FILES[@]}"; do
  FILE_ARGS+=(--file "$FILE")
done

hyenas scan "${FILE_ARGS[@]}" -j 20 --skip-enrich --force

hyenas validate -j 20
hyenas dedup
hyenas prove -j 20
