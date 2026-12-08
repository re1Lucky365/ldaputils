name: Security & Go Checks

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  security-and-go-checks:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository with full history
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Go
        uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
          cache: true

      - name: Run Gitleaks secret scan
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_ENABLE_UPLOAD_SARIF: "false"

      - name: Install and run Betterleaks scan
        run: |
          set -euo pipefail
          curl -sSfL https://raw.githubusercontent.com/betterleaks/betterleaks/main/install.sh | sh -s -- -b /usr/local/bin
          betterleaks detect --source . --redact

      - name: Run Semgrep SAST scan
        uses: semgrep/semgrep-action@v1
        with:
          config: p/ci p/golang
          generateSarif: "1"
          sarifFile: semgrep.sarif

      - name: Upload Semgrep SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif

      - name: Run Go vet and race tests
        run: |
          set -euo pipefail
          go vet ./...
          go test -race ./...
#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="${1:-$(pwd)}"
BUNDLE_DIR="${2:-${HOME}/backups/git-bundles/ldaputils}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BUNDLE_PATH="${BUNDLE_DIR}/ldaputils-${STAMP}.bundle"
SHA_PATH="${BUNDLE_PATH}.sha256"

mkdir -p "${BUNDLE_DIR}"
cd "${REPO_DIR}"

# Confirm expected remote
git remote -v

# Pre-bundle secret & static checks
gitleaks detect --source . --log-opts="--all" --no-banner
betterleaks detect --source . --redact
go vet ./...

# Create full-history bundle across all branches and tags
git bundle create "${BUNDLE_PATH}" --all

# Verify bundle integrity and list advertised refs
git bundle verify "${BUNDLE_PATH}"
git bundle list-heads "${BUNDLE_PATH}"

# Generate checksum manifest
sha256sum "${BUNDLE_PATH}" > "${SHA_PATH}"
sha256sum -c "${SHA_PATH}"

echo "Bundle verified: ${BUNDLE_PATH}"
echo "Checksum written: ${SHA_PATH}"

git remote add upstream https://github.com/stonezdj/ldaputils.git
git fetch upstream --prune

# Compare branch divergence and commit deltas
git log --oneline --graph --left-right --count HEAD...upstream/main
git log --oneline HEAD ^upstream/main

# Inspect changed files and full diff against upstream
git diff --stat upstream/main...HEAD
git diff upstream/main...HEAD

# Gitleaks: scan full Git history and working tree
gitleaks detect --source . --log-opts="--all" -v

# Betterleaks: scan repository with redaction enabled
betterleaks detect --source . --redact
# Semgrep static analysis (output readable findings and SARIF if needed)
semgrep scan --config p/ci --config p/golang .

# Go static analysis, tests, and dependency audit
go vet ./...
go test -race ./...
go list -m -u all

device-comms-guard/
├── README.md
├── config/
│   ├── allowlist_devices.json
│   ├── dns_blocklists.txt
│   └── comms_policy.yaml
├── network/
│   ├── nftables_guard.conf
│   └── quarantine_check.sh
├── host_audit/
│   ├── snapshot_baseline.py
│   └── diff_integrity.py
├── comms_policy/
│   └── audit_permissions_and_rules.md
└── tests/
    └── test_policy_validation.py
Help me write up something for this idea 
I'd like to build something that will stop malicious apps and devices and malware and pop-ups and messages and video chats and callsname: Security Label Validation & PR Security Checks

on:
  issues:
    types: [opened, labeled, unlabeled, reopened, edited]
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  issues: write
  security-events: write

jobs:
  validate-issue-labels:
    if: github.event_name == 'issues'
    runs-on: ubuntu-latest
    steps:
      - name: Validate labels on issue
        uses: actions/github-script@v7
        with:
          script: |
            const issue = context.payload.issue;
            const labels = (issue.labels || []).map((l) => l.name);
            const errors = [];

            if (labels.length === 0) {
              errors.push("At least one label is required on this issue.");
            }

            const hasSecurity = labels.includes("security");
            const sevLabels = labels.filter((l) => l.startsWith("sev:"));
            const typeLabels = labels.filter((l) => l.startsWith("type:"));
            const statusLabels = labels.filter((l) => l.startsWith("status:"));

            const allowedSev = new Set(["sev:critical", "sev:high", "sev:medium", "sev:low"]);
            const allowedType = new Set(["type:advisory", "type:secret-leak", "type:vuln-fix"]);
            const allowedStatus = new Set([
              "status:triage",
              "status:in-progress",
              "status:blocked",
              "status:verified",
            ]);

            for (const s of sevLabels) {
              if (!allowedSev.has(s)) errors.push(`Unknown severity label: \`${s}\``);
            }
            for (const t of typeLabels) {
              if (!allowedType.has(t)) errors.push(`Unknown type label: \`${t}\``);
            }
            for (const st of statusLabels) {
              if (!allowedStatus.has(st)) errors.push(`Unknown status label: \`${st}\``);
            }

            if (hasSecurity) {
              if (sevLabels.length !== 1) {
                errors.push("Issues with \`security\` must have **exactly one** \`sev:*\` label.");
              }
              if (statusLabels.length !== 1) {
                errors.push("Issues with \`security\` must have **exactly one** \`status:*\` label.");
              }
              if (typeLabels.length > 1) {
                errors.push("Issues with \`security\` should have **at most one** \`type:*\` label.");
              }
            } else if (sevLabels.length > 0 || typeLabels.length > 0 || statusLabels.length > 0) {
              errors.push("Namespace labels (\`sev:*\`, \`type:*\`, \`status:*\`) require the \`security\` label.");
            }

            const marker = "<!-- security-label-validation -->";
            const existingComments = await github.rest.issues.listComments({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: issue.number,
            });
            const botComment = existingComments.data.find(
              (c) => c.user?.type === "Bot" && c.body?.includes(marker)
            );

            if (errors.length === 0) {
              if (botComment) {
                await github.rest.issues.deleteComment({
                  owner: context.repo.owner,
                  repo: context.repo.repo,
                  comment_id: botComment.id,
                });
              }
              return;
            }

            const body = [
              marker,
              "### Label Validation Failed",
              "",
              ...errors.map((e) => `- ${e}`),
              "",
              "Expected `security` namespace format: `security`, one `sev:*` (`sev:critical` | `sev:high` | `sev:medium` | `sev:low`), and one `status:*` (`status:triage` | `status:in-progress` | `status:blocked` | `status:verified`).",
            ].join("\n");

            if (botComment) {
              await github.rest.issues.updateComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                comment_id: botComment.id,
                body,
              });
            } else {
              await github.rest.issues.createComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                issue_number: issue.number,
                body,
              });
            }

            core.setFailed(`Issue #${issue.number} failed label validation.`);

  pr-security-scans:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository with full history
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Gitleaks secret scan
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GITLEAKS_ENABLE_UPLOAD_SARIF: "false"

      - name: Install and run Betterleaks scan
        run: |
          set -euo pipefail
          curl -sSfL https://raw.githubusercontent.com/betterleaks/betterleaks/main/install.sh | sh -s -- -b /usr/local/bin || {
            echo "Betterleaks installer unavailable; verify binary or release URL in runner image."
            exit 1
          }
          betterleaks detect --source . --redact

      - name: Run Semgrep SAST scan
        uses: semgrep/semgrep-action@v1
        with:
          config: p/ci
          generateSarif: "1"
          sarifFile: semgrep.sarif

      - name: Upload Semgrep SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
[package]
name = "candle-grad-example"
version = "0.1.0"
edition = "2021"

[dependencies]
candle-core = "0.9.1"
0.1.
0.9.
use candle_core::{Device, Result, Tensor, Var};

fn main() -> Result<()> {
    let device = Device::Cpu;

    // Synthetic training data: true y = 3.0 * x + 2.0
    let x = Tensor::new(&[1.0f32, 2.0, 3.0, 4.0], &device)?;
    let target = Tensor::new(&[5.0f32, 8.0, 11.0, 14.0], &device)?;

    // Learnable parameters wrapped in Var (mutable tensor storage)
    let w = Var::new(0.0f32, &device)?;
    let b = Var::new(0.0f32, &device)?;

    let lr = 0.05f64;

    for step in 0..=100 {
        // Forward pass: w.as_tensor() participates in the autograd graph
        let pred = (x.broadcast_mul(w.as_tensor())?)?.broadcast_add(b.as_tensor())?;
        let diff = (&pred - &target)?;
        let loss = diff.sqr()?.mean_all()?;

        // Compute gradients with respect to all reachable Vars
        let grads = loss.backward()?;

        if step % 20 == 0 {
            let loss_val = loss.to_scalar::<f32>()?;
            let w_val = w.as_tensor().to_scalar::<f32>()?;
            let b_val = b.as_tensor().to_scalar::<f32>()?;
            println!(
                "step {step:3}: loss={loss_val:.6}, w={w_val:.4}, b={b_val:.4}"
            );
        }

        // Manual SGD update on the underlying Var tensors
        if let Some(grad_w) = grads.get(&w) {
            w.set(&w.as_tensor().sub(&(grad_w * lr)?)?)?;
        }
        if let Some(grad_b) = grads.get(&b) {
            b.set(&b.as_tensor().sub(&(grad_b * lr)?)?)?;
        }
    }

    Ok(())
}
3.
2.use candle_core::{Device, Result, Tensor, Var};

fn main() -> Result<()> {
    let device = Device::Cpu;

    // Synthetic training data: true y = 3.0 * x + 2.0
    let x = Tensor::new(&[1.0f32, 2.0, 3.0, 4.0], &device)?;
    let target = Tensor::new(&[5.0f32, 8.0, 11.0, 14.0], &device)?;

    // Learnable parameters wrapped in Var (mutable tensor storage)
    let w = Var::new(0.0f32, &device)?;
    let b = Var::new(0.0f32, &device)?;

    let lr = 0.05f64;

    for step in 0..=100 {
        // Forward pass: w.as_tensor() participates in the autograd graph
        let pred = (x.broadcast_mul(w.as_tensor())?)?.broadcast_add(b.as_tensor())?;
        let diff = (&pred - &target)?;
        let loss = diff.sqr()?.mean_all()?;

        // Compute gradients with respect to all reachable Vars
        let grads = loss.backward()?;

        if step % 20 == 0 {
            let loss_val = loss.to_scalar::<f32>()?;
            let w_val = w.as_tensor().to_scalar::<f32>()?;
            let b_val = b.as_tensor().to_scalar::<f32>()?;
            println!(
                "step {step:3}: loss={loss_val:.6}, w={w_val:.4}, b={b_val:.4}"
            );
        }

        // Manual SGD update on the underlying Var tensors
        if let Some(grad_w) = grads.get(&w) {
            w.set(&w.as_tensor().sub(&(grad_w * lr)?)?)?;
        }
        if let Some(grad_b) = grads.get(&b) {
            b.set(&b.as_tensor().sub(&(grad_b * lr)?)?)?;
        }
    }

    Ok(())
}
[package]
name = "candle-grad-example"
version = "0.1.0"
edition = "2021"

[dependencies]
candle-core = "0.9.1"
ma.PHONY: telagard-addons

telagard-addons: test
	@set -euo pipefail; \
	$(enforce_readonly_staging); \
	python3 "$(WORKSPACE)/telagard/ingest.py"; \
	python3 "$(WORKSPACE)/telagard/addons/indicator_classifier.py"; \
	$(scan_git_secrets); \
	$(enforce_readonly_staging)
ingest.py
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
    re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b"),
    re.compile(r"(?i)\b(bearer|token|password|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+"),
]


def scrub(text: str) -> str:
    out = text
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED:SECRET]", out)
    return out


def staging_is_readonly(staging_dir: Path) -> bool:
    if not staging_dir.exists():
        return True
    for root, dirs, files in os.walk(staging_dir):
        for entry in files + dirs:
            mode = (Path(root) / entry).stat().st_mode
            if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                return False
    return not bool(staging_dir.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def build_summary(events_path: Path, staging_dir: Path) -> dict[str, Any]:
    channel_counts: Counter[str] = Counter()
    indicator_counts: Counter[tuple[str, str]] = Counter()
    total_events = 0

    if events_path.exists():
        for line in events_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            total_events += 1
            channel = scrub(str(rec.get("channel", "unknown")))
            channel_counts[channel] += 1
            for ind in rec.get("indicators", []):
                kind = scrub(str(ind.get("kind", "unknown")))
                val = scrub(str(ind.get("value", "")))
                indicator_counts[(kind, val)] += 1

    top_indicators = [
        {"kind": kind, "value": val, "seen_count": count}
        for (kind, val), count in sorted(indicator_counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1]))
    ]

    payload_core = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entity": "WK Precision Enterprise LLC",
        "staging_readonly": staging_is_readonly(staging_dir),
        "total_events": total_events,
        "by_channel": dict(sorted(channel_counts.items())),
        "indicators": top_indicators,
    }
    digest = hashlib.sha256(
        json.dumps(payload_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {"summary_sha256": digest, **payload_core}


def run(workspace: Path = Path("/home/re1Lucky365/master-hub")) -> Path:
    events_path = workspace / "telagard" / "events.jsonl"
    staging_dir = workspace / "resurface_staging"
    out_file = workspace / "telagard" / "outbox" / "indicator_summary.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    summary = build_summary(events_path, staging_dir)
    out_file.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out_file


if __name__ == "__main__":
    written = run()
    print(f"Wrote {written}")
0
set -euo pipefail
WS="/home/re1Lucky365/master-hub"
cd "$WS"

if [ -d "$WS/resurface_staging" ]; then
  chmod -R a-w "$WS/resurface_staging"
fi

make -C "$WS" test WORKSPACE="$WS"

if [ -d "$WS/resurface_staging" ]; then
  chmod -R a-w "$WS/resurface_staging"
  test -z "$(git -C "$WS" status --porcelain -- resurface_staging)"
  if find "$WS/resurface_staging" -type f -perm /222 | grep -q .; then
    echo "FAIL: writable file detected inside resurface_staging"
    exit 1
  fi
  echo "PASS: resurface_staging is read-only with zero working-tree changes."
fi

git -C "$WS" status --short
1
set -euo pipefail
WS="/home/re1Lucky365/master-hub"
LEDGER_OUT="$WS/telagard/events.jsonl"

# First run populates initial records; second run verifies deduplication
python3 "$WS/telagard/ingest.py"
python3 "$WS/telagard/ingest.py"

# 1. Verify every non-empty line is valid JSON with a unique 64-char hex record_id
python3 - "$LEDGER_OUT" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
assert path.is_file(), f"Missing {path}"
lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
assert len(lines) >= 2, "Expected at least 2 records in events.jsonl"

seen_ids = set()
hex64 = re.compile(r"^[0-9a-f]{64}$")
for idx, line in enumerate(lines, start=1):
    obj = json.loads(line)
    rid = obj.get("record_id", "")
    assert hex64.match(rid), f"Line {idx} has invalid record_id: {rid}"
    assert rid not in seen_ids, f"Duplicate record_id found on line {idx}: {rid}"
    seen_ids.add(rid)

print(f"Verified {len(lines)} unique JSONL records in {path}.")
PY

# 2. Verify zero secret or private-key strings exist in telagard/events.jsonl
if grep -nE -- '(BEGIN (RSA|EC|OPENSSH|PGP|DSA) PRIVATE KEY|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,}|ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})' "$LEDGER_OUT"; then
  echo "FAIL: secret or key marker found in $LEDGER_OUT"
  exit 1
fi
echo "PASS: zero secret markers found in $LEDGER_OUT"
set -euo pipefail
WS="/home/re1Lucky365/master-hub"

mkdir -p "$WS/telagard/schemas" "$WS/telagard/outbox"

cat <<'EOF' > "$WS/telagard/schemas/telagard_event.schema.json"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://wkprecision.local/schemas/telagard-event.schema.json",
  "title": "Telagard Normalized Event & Indicator Record",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "record_id",
    "observed_at_utc",
    "observed_epoch_ms",
    "tz_offset_seconds",
    "channel",
    "source_host",
    "entity",
    "summary",
    "indicators",
    "staging_readonly"
  ],
  "properties": {
    "record_id": {
      "type": "string",
      "pattern": "^[0-9a-f]{64}$"
    },
    "observed_at_utc": {
      "type": "string",
      "format": "date-time"
    },
    "observed_epoch_ms": {
      "type": "integer",
      "minimum": 0
    },
    "tz_offset_seconds": {
      "type": "integer",
      "minimum": -43200,
      "maximum": 50400
    },
    "channel": {
      "type": "string",
      "enum": [
        "sms_outreach",
        "device_diag",
        "repo_audit",
        "cloud_triage",
        "incident_log",
        "network_guard"
      ]
    },
    "source_host": {
      "type": "string",
      "minLength": 1,
      "maxLength": 128
    },
    "entity": {
      "type": "string",
      "minLength": 1,
      "maxLength": 128
    },
    "summary": {
      "type": "string",
      "minLength": 1,
      "maxLength": 1024
    },
    "indicators": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["kind", "value", "action"],
        "properties": {
          "kind": {
            "type": "string",
            "enum": [
              "phone",
              "handle",
              "url",
              "domain",
              "ip",
              "sha256",
              "advisory_id"
            ]
          },
          "value": {
            "type": "string",
            "maxLength": 256
          },
          "action": {
            "type": "string",
            "maxLength": 128
          }
        }
      }
    },
    "staging_readonly": {
      "type": "boolean"
    }
  }
}
EOF

cat <<'EOF' > "$WS/telagard/ingest.py"
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
    re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b"),
    re.compile(r"(?i)\b(bearer|token|password|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+"),
]

ALLOWED_CHANNELS = {
    "sms_outreach",
    "device_diag",
    "repo_audit",
    "cloud_triage",
    "incident_log",
    "network_guard",
}

ALLOWED_INDICATOR_KINDS = {
    "phone",
    "handle",
    "url",
    "domain",
    "ip",
    "sha256",
    "advisory_id",
}

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def scrub_text(value: str) -> str:
    out = value
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED:SECRET]", out)
    return out


def compute_record_id(core_payload: dict[str, Any]) -> str:
    canonical = json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def is_staging_readonly(staging_dir: Path) -> bool:
    if not staging_dir.exists():
        return True
    for root, dirs, files in os.walk(staging_dir):
        for name in files + dirs:
            mode = (Path(root) / name).stat().st_mode
            if mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
                return False
    return not bool(staging_dir.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def validate_record(record: dict[str, Any]) -> None:
    expected_keys = {
        "record_id",
        "observed_at_utc",
        "observed_epoch_ms",
        "tz_offset_seconds",
        "channel",
        "source_host",
        "entity",
        "summary",
        "indicators",
        "staging_readonly",
    }
    if set(record.keys()) != expected_keys:
        raise ValueError(f"Record keys mismatch: {sorted(record.keys())}")
    if not HEX64_RE.match(str(record["record_id"])):
        raise ValueError("Invalid record_id SHA-256 format")
    if not isinstance(record["observed_epoch_ms"], int) or record["observed_epoch_ms"] < 0:
        raise ValueError("Invalid observed_epoch_ms")
    if not isinstance(record["tz_offset_seconds"], int) or not (-43200 <= record["tz_offset_seconds"] <= 50400):
        raise ValueError("Invalid tz_offset_seconds")
    if record["channel"] not in ALLOWED_CHANNELS:
        raise ValueError(f"Unsupported channel: {record['channel']}")
    for field in ("source_host", "entity", "summary"):
        val = record[field]
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing required string field: {field}")
    if not isinstance(record["indicators"], list):
        raise Valu 
README.md

# LDAP utilities


## Usage

Query LDAP/Active Directory users
```
docker run -it firstfloor/ldaputils:2.0 bash
>ldaputils
The ldap.json file doesn't exist, create a new one

# update the json with your ldap configurations
>vi ldap.json

# Search the ldap user with this command
>ldaputils -username mike02
================================================
Verify basic LDAP information
Start to search users
==> No LDAP user found in current search conditions.
Trying to find user mike02
==> User mike02 found!
==> User email is empty!
==> User in the group with dn: [cn=harbor_users,ou=groups,dc=example,dc=com] OnboardGroup: true
================================================
```

Launch:
./ldaputils -webserver

Go to the website3:
http://localhost:8080/

