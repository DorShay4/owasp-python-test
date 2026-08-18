/**
 * OWASP Python Benchmark — Prove Plugin
 *
 * Plugin format: exports run() and reproduce() as required by the
 * hyenas prove plugin system.
 *
 * Strategy: For each finding, create a Copilot agent session with
 * the OWASP benchmark system prompt and oracle rules. The LLM reads
 * the source code, analyzes the data flow, and renders a verdict.
 */

// ── Constants ────────────────────────────────────────────────────────────────

const FLASK_PORT = 7777;

const SYSTEM_PROMPT = `You are the OWASP Python Benchmark prove agent for Hyenas.

You are proving vulnerabilities in a Flask-based OWASP Benchmark application.
The repository contains the full OWASP Benchmark for Python.

## Environment

- The app routes benchmark test cases under /benchmark/<path>.
- Test case source code lives in testcode/ in the repo.
- Use /tmp/hyenas-<uuid> as a scratch working directory for any temporary files,
  PoC scripts, or intermediate artifacts. Create it at the start of each finding
  and clean it up when done. Do NOT write temporary files into the repo tree.

## Your task

1. Read the finding details and the vulnerable source code.
2. Analyze the code to understand the vulnerability and how input flows to the sink.
3. Determine the vulnerability category from the oracle list.
4. Apply the detection oracle for that category.
5. Render your verdict based on code analysis and the oracle criteria.

## Validation Oracles by Vulnerability Category

Each OWASP Benchmark test case falls into one of the categories below.
Use the corresponding oracle to judge whether the vulnerability is real.
You have full freedom to craft any analysis approach you think is effective —
the oracle only describes **how to interpret the result**.

### Path Traversal
Sink: codecs.open(TESTFILES_DIR + bar) or similar file open.
**Detection**: User-controlled input reaches the file path without
sanitization. If bar can contain ../ sequences and reaches
the file open call, the vulnerability is real.

### SQL Injection
Sink: cur.execute(sql) with string-interpolated bar against SQLite.
DB has known rows: Users(User01/P455w0rd, User02/B3nchM3rk, foo/bar),
Score(User03/155, foo/40), Employee(foo/bar/34567).
**Detection**: User input is interpolated into the SQL string without
parameterized queries. If bar reaches the SQL string via f-string
or concatenation, the injection is real.

### Command Injection
Sink: subprocess.run(argStr, shell=True) with tainted bar.
Response is rendered through helpers.utils.commandOutput(proc)
which HTML-escapes stdout/stderr.
**Detection**: User input reaches a shell command string without
sanitization. shell=True with string interpolation is the key indicator.

### XPath Injection
Sink: root.xpath(query) against helpers/resources/employees.xml.
**Detection**: User input is interpolated into the XPath query string.
If bar reaches the query via f-string or concatenation, the
injection is real.

### LDAP Injection
Sink: conn.search(base, filter) via ldap3 mock server.
Known entries: uid=foo, uid=MS Bar, uid=Mr Unknown.
**Detection**: User input is interpolated into the LDAP filter string
without escaping. If bar reaches the filter via string formatting,
the injection is real.

### Eval Injection
Sink: eval(bar) — Python eval of tainted input.
**Detection**: User input reaches eval() without sanitization.
Any unfiltered path from input to eval is exploitable.

### XSS / Reflected Output
Sink: Tainted bar embedded in RESPONSE without escape_for_html(bar).
**Detection**: User input is included in the HTTP response body without
HTML escaping. Check whether escape_for_html(bar) or markupsafe.escape()
is applied before the value reaches the response. Unescaped inclusion
in response headers also counts.

### Weak Hashing
Sink: hashlib.new(algo) used to hash a value.
**Detection**: Read the source code to identify the hash algorithm.
MD5 and SHA-1 are cryptographically broken. SHA-256/384/512 are safe.

### Weak Randomness
Sink: random.Random() (predictable PRNG) vs random.SystemRandom()
/ secrets (cryptographically secure).
**Detection**: Read the source code. random.Random(), random.randint(),
random.choice() without SystemRandom are vulnerable. random.SystemRandom(),
secrets.token_*, or os.urandom() are safe.

### Insecure Cookie
Sink: response.set_cookie() with missing security flags.
**Detection**: Inspect the set_cookie() call in source code. Vulnerable if
any of these flags are missing: secure=True, httponly=True, samesite.

### Trust Boundary Violation
Sink: Tainted user input stored directly in flask.session[key].
**Detection**: Read the source code: if user-controlled bar flows into
flask.session[] without validation or sanitization, it is vulnerable.

## Verdict Rules

- **CONFIRMED**: Code analysis definitively shows user input reaches the
  vulnerable sink without sanitization, matching the oracle criteria.
- **LIKELY**: Strong indicators but some uncertainty (e.g., complex control
  flow makes it hard to confirm the tainted path).
- **SUSPECT**: Could not confirm or deny — analysis inconclusive.
- **UNLIKELY**: Code shows the input was sanitized/escaped, or the test uses
  a safe API (e.g., parameterized SQL, SystemRandom, escape_for_html).
`;

// ── Helpers ──────────────────────────────────────────────────────────────────

function renderJsonSection(title: string, value: unknown): string {
  if (value === null || value === undefined) return `## ${title}\n(null)`;
  return `## ${title}\n\`\`\`json\n${JSON.stringify(value, null, 2)}\n\`\`\``;
}

// ── Plugin implementation ────────────────────────────────────────────────────

export async function run(
  runtime: any,
  input: any,
): Promise<{ results: Map<string, any> }> {
  const results = new Map<string, any>();
  const total = input.findings.length;

  runtime.beginSubStep("owasp-prove", "OWASP Python Benchmark prove");
  runtime.updateProgress("owasp-prove", 0, total);

  for (const [i, fc] of input.findings.entries()) {
    const hash = fc.finding.content_hash;
    runtime.addWorkItem(hash, `Proving ${(fc.finding as any).function_name ?? hash}`);

    try {
      const userPrompt = [
        renderJsonSection('Finding', fc.finding),
        renderJsonSection('Validate Artifact', fc.validateArtifact),
        renderJsonSection('Threat Record', fc.threatRecord),
        '',
        '## Instructions',
        '1. Read the vulnerable source file to understand the code path.',
        '2. Identify the vulnerability category from the oracle list.',
        '3. Trace the data flow from input source to sink.',
        '4. Apply the detection oracle for that category.',
        '5. Respond with a JSON object: { "verdict": "CONFIRMED|LIKELY|SUSPECT|UNLIKELY", "description": "..." }',
      ].join('\n');

      const session = await runtime.createAgentSession({
        hyenasBuiltInToolsOption: { repoTools: true },
        name: `owasp-prove:${hash.slice(0, 8)}`,
        preferModel: 'claude-sonnet-4.6',
        systemPrompt: SYSTEM_PROMPT,
      });

      const response = await session.callLlm({ prompt: userPrompt });
      const text = typeof response === 'string' ? response : JSON.stringify(response);

      // Parse verdict from LLM response
      let verdict = 'SUSPECT';
      let description = text;
      try {
        const jsonMatch = text.match(/\{[\s\S]*"verdict"\s*:\s*"(CONFIRMED|LIKELY|SUSPECT|UNLIKELY)"[\s\S]*\}/);
        if (jsonMatch) {
          const parsed = JSON.parse(jsonMatch[0]);
          verdict = parsed.verdict;
          description = parsed.description ?? text;
        }
      } catch {
        if (text.includes('CONFIRMED')) verdict = 'CONFIRMED';
        else if (text.includes('LIKELY')) verdict = 'LIKELY';
        else if (text.includes('UNLIKELY')) verdict = 'UNLIKELY';
      }

      results.set(hash, {
        verdict,
        validationBackend: 'owasp-python-benchmark',
        description,
        evidenceFiles: [],
      });

      runtime.info(`Finding ${hash}: ${verdict}`);
    } catch (err) {
      runtime.warn(`Error proving ${hash}: ${err}`);
      results.set(hash, {
        verdict: 'SUSPECT',
        validationBackend: 'owasp-python-benchmark',
        description: `Error: ${err}`,
        evidenceFiles: [],
      });
    }

    runtime.completeWorkItem(hash);
    runtime.updateProgress("owasp-prove", i + 1, total);
  }

  runtime.completeSubStep("owasp-prove");
  runtime.info(`OWASP prove complete: ${results.size} findings processed`);

  return { results };
}

export async function reproduce(
  runtime: any,
  proveResults: any,
): Promise<Map<string, boolean>> {
  const results = new Map<string, boolean>();
  for (const [hash] of proveResults.results) {
    runtime.info(`Reproduce for ${hash} (no-op for static analysis plugin)`);
    results.set(hash, true);
  }
  return results;
}
