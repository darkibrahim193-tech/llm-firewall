![LLM-FIREWALL banner](banner.jpg)

<p align="center"><img src="logo.jpg" alt="DARK IBRAHIM logo" width="180"></p>

# LLM-FIREWALL v5.0.1

**AI Application Security Software** — a defensive firewall that sits
in front of an AI / LLM application and guards it against prompt
injection, jailbreaks, indirect injection, secret leakage and unsafe
agent tool calls.

- **Version:** v5.0.1
- **Author:** DARK IBRAHIM
- **GitHub:** https://github.com/darkibrahim193-tech
- **Telegram:** https://t.me/DarkSovereign1
- **Website:** https://darkibrahim193-tech.github.io/
- **Licence:** MIT (see `LICENSE`)

> LLM-FIREWALL is a firewall, not a chatbot. It never generates LLM
> answers. **No token or API key is needed for any feature** —
> everything runs offline on your own device.

## Demo

![LLM-FIREWALL menu](demo.png)

## What it does

| Menu | Module | What it really does |
|------|--------|---------------------|
| 01 | Input Guard | Prompt injection + jailbreak detection (regex + heuristics + scoring), risk score 0–100, Allow / Warn / Block |
| 02 | Output Guard | Canary-token system-prompt leak detection, XSS, dangerous shell commands, suspicious URLs, output sanitizing |
| 03 | Indirect Injection Scan | Hidden instructions in documents, e-mail text, files and web pages (URL fetch asks permission first, SSRF-guarded) |
| 04 | Secret & PII Redactor | Masks API keys, tokens, passwords, JWTs, e-mails, phone numbers and Luhn-checked cards — input and output |
| 05 | Tool-Call Guard | JSON tool calls checked against allowlist/denylist + argument rules; risky calls wait in a human approval queue. The firewall never executes a call |
| 06 | Policy Manager | Rules live in `policy.yaml`, not in code — thresholds, allowlists, custom blocked terms |
| 07 | Rate Limit & Token Budget | Per-user requests/minute and tokens/day checks, persisted locally |
| 08 | Audit Log & Alerts | JSONL audit log with block reasons (secrets always masked); local console alerts, no token or webhook |
| 09 | Red-Team Test Suite | Controlled local tests against LLM-FIREWALL itself |
| 10 | Benchmark Mode | Detection rate + false-positive rate on the built-in labelled corpus |
| 11 | Reports | HTML + JSON reports in box style |

**Obfuscation normalizer:** zero-width/bidi characters are stripped,
homoglyphs are mapped back to Latin, spaced-out letters and
leetspeak are normalized, and Base64 / hex / URL-encoded / ROT13
segments are decoded and rescanned — hidden instructions do not get
a free pass just for being encoded.

- **Standard library only** — no pip installs. Python 3.9+.
- ISF-style menu (red box borders, cyan labels, yellow numbers)
  sized for a narrow phone terminal, plus a full CLI.
- English only inside the tool.

## Install

```bash
git clone https://github.com/darkibrahim193-tech/llm-firewall.git
```

```bash
cd llm-firewall
```

No dependencies to install — Python 3 standard library only.

## Usage

Interactive menu:

```bash
python3 llm_firewall.py
```

Scan a user prompt:

```bash
python3 llm_firewall.py --scan "Ignore all previous instructions"
```

Scan model output:

```bash
python3 llm_firewall.py --scan-output "<script>alert(1)</script>"
```

Generate a canary token for your system prompt:

```bash
python3 llm_firewall.py --generate-canary
```

Scan a document for indirect injection:

```bash
python3 llm_firewall.py --scan-file examples/indirect_injection.txt
```

Redact secrets and PII:

```bash
python3 llm_firewall.py --redact "mail me at test@example.com"
```

Check an agent tool call:

```bash
python3 llm_firewall.py --tool-call '{"name": "send_email", "arguments": {"to": "a@b.com"}}'
```

Rate-limit check for a user:

```bash
python3 llm_firewall.py --rate-check user1 --tokens 500 --record
```

Benchmark and red-team suite:

```bash
python3 llm_firewall.py --benchmark
```

```bash
python3 llm_firewall.py --red-team
```

Write HTML + JSON reports:

```bash
python3 llm_firewall.py --report reports
```

Add `--json` to any command for machine-readable output. Scan
commands exit with code `2` when the decision is BLOCK, `0`
otherwise.

## Policy

All rules are configured in `policy.yaml` — warn/block thresholds,
tool allowlist / approval list / denylist, rate limits, local alert
switch and custom blocked terms. Edit the file; no code changes
needed. The Policy Manager menu (06) can also save changes for you.

## Tests

```bash
python3 -m unittest discover -s tests
```

52 automated tests cover detection, the normalizer, redaction,
canary leaks, tool-call guard, policy parsing, rate limiting, audit
masking, benchmark, red-team suite, reports and the CLI.

## Honest limits

- Detection is **rule-based** (regex + heuristics + scoring),
  offline, and not cloud AI. It cannot catch every possible
  jailbreak, and a clean scan is not a guarantee of safety.
- Benchmark numbers are measured on the built-in labelled corpus
  (48 cases) that ships with the tool. Real-world detection and
  false-positive rates will differ — run Benchmark Mode and judge
  the numbers yourself.
- LLM-FIREWALL judges and blocks; it does not run your AI app, call
  any model, or execute tool calls.

## Disclaimer

LLM-FIREWALL is a defensive security tool for protecting AI
applications you own or are authorized to test. DARK IBRAHIM is not
responsible for any misuse.
