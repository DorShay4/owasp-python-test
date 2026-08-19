/**
 * OWASP Python Benchmark — Prove Agent
 *
 * Lifecycle:
 *   prepare  → build Docker image with Python + deps (one-time)
 *   proveFinding → start Flask app, run PoC, collect evidence
 *   cleanup  → tear down any leftover containers
 *
 * Docker image setup:
 *   - Base: python:3.12-slim
 *   - Install uv (fast Python package manager)
 *   - Copy requirements.txt and install deps
 *   - Copy the full repository into /app
 *
 * App launch:
 *   uv run flask --app app.py run --debug --port 7777 --cert=adhoc
 *
 * The app serves on https://localhost:7777 inside the container.
 * PoC scripts should use --insecure / verify=False since the cert is self-signed.
 */

type LogLevel = 'debug' | 'info' | 'warn' | 'error';

interface ProveAgentDescriptor {
  id: string;
  name: string;
  description: string;
  sourcePath: string;
}

interface ProveRunContext {
  apiVersion: 1;
  agent: ProveAgentDescriptor;
  repoPath: string;
  hyenasDir: string;
  module?: string;
  selectedFindingHashes: string[];
  options: {
    force: boolean;
    minConfidence: 'SUSPECT' | 'LIKELY';
    targetContentHash?: string;
    concurrency: number;
    stages: Array<1 | 2 | 3>;
  };
  artifactPaths: {
    prepareManifestPath?: string;
    repoMapPath?: string;
    scopeJsonPath?: string;
    threatModelPath?: string;
  };
  scopeJson: Record<string, unknown> | null;
  helpers: ProveAgentHelpers;
}

interface ProveFindingContext {
  finding: {
    content_hash: string;
    function_name: string;
    [key: string]: unknown;
  };
  validateArtifact: Record<string, unknown> | null;
  threatRecord: Record<string, unknown> | null;
  proveDir: string;
}

interface ProveAgentSession {
  run: ProveRunContext;
  [key: string]: unknown;
}

interface ProveAgentHelpers {
  log(level: LogLevel, message: string, details?: Record<string, unknown>): void;
  readRepoFile(input: { filePath: string; startLine?: number; endLine?: number }): Promise<string>;
  readHyenasFile(input: { filePath: string; startLine?: number; endLine?: number }): Promise<string>;
  searchRepo(input: { pattern: string; glob?: string; maxCount?: number }): Promise<string>;
  writeFindingArtifact(input: { findingContentHash: string; relativePath: string; content: string }): Promise<string>;
  runCommand(input: {
    command: string;
    cwdKind?: 'repo' | 'hyenas' | 'finding' | 'agent';
    cwdRelative?: string;
    findingContentHash?: string;
    timeoutMs?: number;
    env?: Record<string, string>;
  }): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean }>;
  callCopilot(input: {
    callerName: string;
    findingContentHash: string;
    systemPrompt: string;
    userPrompt: string;
    timeoutMs?: number;
  }): Promise<ProveAgentFindingResult>;
}

interface ProveAgentFindingResult {
  verdict: 'UNLIKELY' | 'SUSPECT' | 'LIKELY' | 'CONFIRMED';
  validation_backend?: 'gdb' | 'injection' | 'targeted' | 'custom';
  stage1_result?: Record<string, unknown> | null;
  stage2_result?: Record<string, unknown> | null;
  stage3_result?: Record<string, unknown> | null;
  poc_path?: string | null;
  evidence_files?: string[];
  enrichment_used?: {
    annotated_source: boolean;
    debate_consensus: boolean;
    exploit_chain: boolean;
  };
}

interface ProveAgentModule {
  prepare(run: ProveRunContext): Promise<ProveAgentSession>;
  proveFinding(session: ProveAgentSession, ctx: ProveFindingContext): Promise<ProveAgentFindingResult>;
  cleanup?(session: ProveAgentSession): Promise<void>;
}

// ── Constants ────────────────────────────────────────────────────────────────

const DOCKER_IMAGE = 'hyenas-owasp-python-benchmark';
const FLASK_PORT = 7777;
const FLASK_STARTUP_WAIT_MS = 5_000;
const FLASK_STARTUP_TIMEOUT_MS = 30_000;
const POC_TIMEOUT_MS = 60_000;
const CONTAINER_NAME_PREFIX = 'hyenas-owasp-prove-';

function buildContainerName(contentHash: string): string {
  const hashPrefix = contentHash.slice(0, 12);

  if (!/^[a-f0-9]{12}$/i.test(hashPrefix)) {
    throw new Error(`Invalid content hash prefix for container name: ${hashPrefix}`);
  }

  return `${CONTAINER_NAME_PREFIX}${hashPrefix.toLowerCase()}`;
}

const DOCKERFILE_CONTENT = `
FROM python:3.12-slim

# Install uv for fast dependency management
RUN pip install --no-cache-dir uv

WORKDIR /app

# Install Python dependencies first (layer caching)
COPY requirements.txt .
RUN uv pip install --system -r requirements.txt

# Install pyOpenSSL for --cert=adhoc (self-signed HTTPS)
RUN uv pip install --system pyOpenSSL

# Copy the full application
COPY . .

# Expose the Flask port
EXPOSE ${FLASK_PORT}

# Default: start the Flask app with HTTPS on port 7777
CMD ["uv", "run", "flask", "--app", "app.py", "run", "--debug", "--host", "0.0.0.0", "--port", "${FLASK_PORT}", "--cert=adhoc"]
`.trim();

// ── System prompt ────────────────────────────────────────────────────────────

const SYSTEM_PROMPT = `You are the OWASP Python Benchmark prove agent for Hyenas.

You are proving vulnerabilities in a Flask-based OWASP Benchmark application
running inside a Docker container with HTTPS on port ${FLASK_PORT}.

## Environment

- The app is already running at https://localhost:${FLASK_PORT} inside the container.
- The TLS certificate is self-signed (--cert=adhoc), so always use --insecure
  with curl or verify=False with Python requests.
- The app routes benchmark test cases under /benchmark/<path>.
- Test case source code lives in testcode/ in the repo.
- Use /tmp/hyenas-<uuid> as a scratch working directory for any temporary files,
  PoC scripts, or intermediate artifacts. Create it at the start of each finding
  and clean it up when done. Do NOT write temporary files into the repo tree.

## Your task

1. Read the finding details and the vulnerable source code.
2. Craft a PoC that demonstrates the vulnerability.
3. Execute the PoC against the running app using run_host_command.
4. Analyze the response to determine if the vulnerability is confirmed.
5. Save the PoC script and evidence with write_finding_artifact.
6. Submit a verdict via submit_finding_result.

## Validation Oracles by Vulnerability Category

Each OWASP Benchmark test case falls into one of the categories below.
Use the corresponding oracle to judge whether exploitation succeeded.
You have full freedom to craft any PoC you think is effective — the
oracle only describes **how to interpret the result**.

Always compare against a **baseline request** (benign input) to avoid
false confirmations from generic error pages.

### Path Traversal
Sink: \`codecs.open(TESTFILES_DIR + bar)\` or similar file open.
**Detection**: Response body contains content from a file outside
TESTFILES_DIR (e.g., \`root:x:0:0\` from /etc/passwd, or content
from a known file at a different path). Baseline returns normal
file content or an error for a safe filename.

### SQL Injection
Sink: \`cur.execute(sql)\` with string-interpolated \`bar\` against SQLite.
DB has known rows: Users(User01/P455w0rd, User02/B3nchM3rk, foo/bar),
Score(User03/155, foo/40), Employee(foo/bar/34567).
**Detection**: Response contains more DB rows than baseline, or
reveals data from a different table/column than intended. Error
messages containing SQL syntax details also count as evidence.

### Command Injection
Sink: \`subprocess.run(argStr, shell=True)\` with tainted \`bar\`.
Response is rendered through \`helpers.utils.commandOutput(proc)\`
which HTML-escapes stdout/stderr.
**Detection**: Response contains output from an attacker-chosen
command that would not appear in normal operation. Any content
in stdout/stderr that the benign baseline does not produce is
evidence of injection.

### XPath Injection
Sink: \`root.xpath(query)\` against helpers/resources/employees.xml.
**Detection**: Response returns a different number of XML entries
than baseline — typically all records instead of one or zero.
Error messages revealing XPath syntax are also evidence.

### LDAP Injection
Sink: \`conn.search(base, filter)\` via ldap3 mock server.
Known entries: uid=foo, uid=MS Bar, uid=Mr Unknown.
**Detection**: Response contains more LDAP entries than baseline,
or entries that the intended query should not return.

### Eval Injection
Sink: \`eval(bar)\` — Python eval of tainted input.
**Detection**: Response contains output produced by evaluating
attacker-controlled Python expressions. If the attacker can
make the response differ meaningfully from baseline (e.g.,
producing computed values, importing modules, or executing
OS commands), the injection is confirmed.

### XSS / Reflected Output
Sink: Tainted \`bar\` embedded in RESPONSE without \`escape_for_html(bar)\`.
**Detection**: Response body contains attacker-supplied HTML/JS
markup in its literal, unescaped form. Compare against baseline:
the same characters should appear as HTML entities (\`&lt;\`,
\`&amp;\`, etc.) in a safe implementation. For header-injection
variants, check if a custom response header contains the payload.

### Weak Hashing
Sink: \`hashlib.new(algo)\` used to hash a value.
**Detection**: Read the source code to identify the hash algorithm.
MD5 (32 hex chars) and SHA-1 (40 hex chars) are cryptographically
broken. SHA-256/384/512 are safe. You can also confirm by inspecting
the hash output length in the response. This is primarily a
static-analysis verdict.

### Weak Randomness
Sink: \`random.Random()\` (predictable PRNG) vs \`random.SystemRandom()\`
/ \`secrets\` (cryptographically secure).
**Detection**: Read the source code. \`random.Random()\`, \`random.randint()\`,
\`random.choice()\` without SystemRandom are vulnerable. \`random.SystemRandom()\`,
\`secrets.token_*\`, or \`os.urandom()\` are safe. Runtime seed analysis
is impractical; prefer a static-analysis verdict for this category.

### Insecure Cookie
Sink: \`response.set_cookie()\` with missing security flags.
**Detection**: Inspect the \`Set-Cookie\` response header. Vulnerable if
any of these flags are missing: \`Secure\`, \`HttpOnly\`, \`SameSite\`.
Compare against the test's own code or a known-safe test to confirm
which flags are absent.

### Trust Boundary Violation
Sink: Tainted user input stored directly in \`flask.session[key]\`.
**Detection**: This category has no observable runtime difference
between safe and unsafe handling. Read the source code: if
user-controlled \`bar\` flows into \`flask.session[]\` without
validation or sanitization, it is vulnerable. Verdict must be
based on code inspection, not HTTP response analysis.

## Verdict Rules

- **CONFIRMED**: PoC demonstrates the vulnerability with concrete runtime
  evidence matching the detection criteria above.
- **LIKELY**: Detection criteria partially match (e.g., error message
  suggests injection worked but full output not visible), OR static
  analysis is definitive (weak hash, weak random, trust boundary).
- **SUSPECT**: Could not confirm or deny — detection inconclusive.
- **UNLIKELY**: Detection shows the input was sanitized/escaped, or the
  test uses a safe API (e.g., parameterized SQL, SystemRandom,
  escape_for_html).
`;

// ── Helpers ──────────────────────────────────────────────────────────────────

function renderJsonSection(title: string, value: unknown): string {
  if (value === null || value === undefined) return `## ${title}\n(null)`;
  return `## ${title}\n\`\`\`json\n${JSON.stringify(value, null, 2)}\n\`\`\``;
}

function buildUserPrompt(run: ProveRunContext, ctx: ProveFindingContext): string {
  return [
    `Prove agent: ${run.agent.name} (${run.agent.id})`,
    `Repository: ${run.repoPath}`,
    `App URL: https://localhost:${FLASK_PORT} (inside container, self-signed cert)`,
    '',
    renderJsonSection('Finding', ctx.finding),
    renderJsonSection('Validate Artifact', ctx.validateArtifact),
    renderJsonSection('Threat Record', ctx.threatRecord),
    '',
    '## Instructions',
    '1. Read the vulnerable source file from the repo to understand the code path.',
    '2. Identify the HTTP endpoint and parameter that triggers the vulnerability.',
    '3. Write a PoC script (curl or Python) and save it with write_finding_artifact.',
    '4. Execute the PoC against the running app with run_host_command.',
    '5. Analyze the output and submit your verdict with submit_finding_result.',
    '',
    'Remember: use --insecure or verify=False for HTTPS requests.',
  ].join('\n');
}

// ── Agent implementation ─────────────────────────────────────────────────────

const agent: ProveAgentModule = {
  async prepare(run) {
    const { helpers } = run;

    helpers.log('info', 'Building Docker image for OWASP Python Benchmark', {
      image: DOCKER_IMAGE,
    });

    // Write the Dockerfile to the repo
    await helpers.writeFindingArtifact({
      findingContentHash: '_setup',
      relativePath: 'Dockerfile',
      content: DOCKERFILE_CONTENT,
    });

    // Build the Docker image from the repo directory
    const buildResult = await helpers.runCommand({
      command: `docker build -t ${DOCKER_IMAGE} -f - . <<'DOCKERFILE'\n${DOCKERFILE_CONTENT}\nDOCKERFILE`,
      cwdKind: 'repo',
      timeoutMs: 300_000, // 5 min for image build
    });

    if (buildResult.exitCode !== 0) {
      helpers.log('error', 'Docker build failed', {
        stderr: buildResult.stderr.slice(-2000),
      });
      throw new Error(`Docker build failed (exit ${buildResult.exitCode}): ${buildResult.stderr.slice(-500)}`);
    }

    helpers.log('info', 'Docker image built successfully', { image: DOCKER_IMAGE });

    return { run, dockerImage: DOCKER_IMAGE };
  },

  async proveFinding(session, ctx) {
    const { run } = session;
    const { helpers } = run;
    const hash = ctx.finding.content_hash;
    let containerName: string;

    try {
      containerName = buildContainerName(hash);
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid content hash prefix for container name';
      helpers.log('error', message, { contentHash: hash });
      return { verdict: 'SUSPECT', evidence_files: [] };
    }

    helpers.log('info', `Starting Flask app for finding ${hash}`, { containerName });

    // Start the container in detached mode
    const startResult = await helpers.runCommand({
      command: [
        'docker run -d --rm',
        `--name ${containerName}`,
        `-p ${FLASK_PORT}:${FLASK_PORT}`,
        DOCKER_IMAGE,
      ].join(' '),
      cwdKind: 'repo',
      timeoutMs: 30_000,
    });

    if (startResult.exitCode !== 0) {
      helpers.log('error', 'Failed to start container', { stderr: startResult.stderr });
      return { verdict: 'SUSPECT', evidence_files: [] };
    }

    // Wait for Flask to become ready
    const deadline = Date.now() + FLASK_STARTUP_TIMEOUT_MS;
    let ready = false;
    while (Date.now() < deadline) {
      const probe = await helpers.runCommand({
        command: `curl -sk -o /dev/null -w '%{http_code}' https://localhost:${FLASK_PORT}/`,
        timeoutMs: 5_000,
      });
      if (probe.stdout.trim() === '200' || probe.stdout.trim() === '302') {
        ready = true;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, FLASK_STARTUP_WAIT_MS));
    }

    if (!ready) {
      helpers.log('warn', 'Flask app did not become ready in time, proceeding anyway');
    }

    try {
      // Delegate to Copilot for PoC generation and execution
      return await helpers.callCopilot({
        callerName: `prove-repo:${run.agent.id}:${ctx.finding.function_name}`,
        findingContentHash: hash,
        systemPrompt: SYSTEM_PROMPT,
        userPrompt: buildUserPrompt(run, ctx),
        timeoutMs: POC_TIMEOUT_MS,
      });
    } finally {
      // Always stop the container
      await helpers.runCommand({
        command: `docker stop ${containerName} 2>/dev/null || true`,
        timeoutMs: 15_000,
      });
    }
  },

  async cleanup(session) {
    session.run.helpers.log('info', 'Cleaning up OWASP Python Benchmark prove agent');

    // Kill any leftover containers from this agent
    await session.run.helpers.runCommand({
      command: 'docker ps -q --filter "name=hyenas-owasp-prove-" | xargs -r docker stop 2>/dev/null || true',
      timeoutMs: 15_000,
    });
  },
};

export default agent;
