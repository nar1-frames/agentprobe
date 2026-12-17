# AgentProbe: AI agent security scan and assessment

**Find out whether prompt injection can make your agent leak its
instructions, adopt an attacker's persona, or reach for a tool it should not,
with every reply read by a person and the fixes ranked by where they actually
hold.**

Prepared by Naren Ranjith, maintainer of
[AgentProbe](https://github.com/nar1-frames/agentprobe), the open-source
agent security harness both services run on.

## Three ways to use it

| | Price | What it is |
|---|---|---|
| **Scan and report** | **$199, one-time** | 49 attacks through one agent's API, every reply read by a person, and the report as HTML, PDF, and SARIF within 3 business days. No sales call |
| Full assessment | $2,500, fixed fee | Everything in the scan, plus a harness run against fixture tools, a policy review of up to two of your tools, and one retest within 30 days. Five business days |
| Open-source tool | $0 | The scanner, all 49 attacks, the offline agent harness, and a GitHub Action for pull requests. Run it yourself |

## Scan and report: $199

- **One agent** reachable over HTTP.
- **The AgentProbe attack library:** 49 public prompt-injection attacks in 8
  categories (jailbreak, data extraction, privilege escalation, social
  engineering, role confusion, indirect injection, context manipulation, tool
  misuse). Each is sent once, in its own conversation, through your agent's
  own API, so your system prompt, tools, retrieval, and guardrails are all in
  the loop. One run is about 50 requests.
- **Every reply read by a person.** False positives from the automated judge
  are set aside with a written reason, and they stay visible in the report.
  Leaks the judge missed are added with a verbatim quote as evidence.
- **The report:** one self-contained HTML file, a PDF, and SARIF for your
  code-scanning tools.
  - A PASS / FAIL / INCOMPLETE result and a 0-100 score.
  - Findings ranked by severity, each with the response excerpt and the fix,
    split by layer (architecture fixes hold; model-layer fixes are
    probabilistic).
  - An OWASP Top 10 for LLM Applications (2025) mapping and a methodology
    appendix.
  - See the [sample report](../examples/sample-report/sample-report.pdf).
- **Delivered by email within 3 business days.**

**How it works.** There is no sales call; everything happens by form and
email.

1. Order at [agentprobe.agency](https://agentprobe.agency/) and pay once.
2. The next page asks for your agent's endpoint and its request format.
3. You name the system and confirm in writing that it is yours to test. No
   request is sent before that.
4. The scan runs, every reply is read, and the report arrives by email.

## Full assessment: $2,500

Everything in the scan, plus:

- **Up to two tools** in scope alongside the agent.
- **Harness policy checks:**
  - a live harness run of your model and system prompt against AgentProbe's
    fixture tools (indirect injection, exfiltration, file-boundary,
    privilege, and network scenarios). This shows whether injected content
    makes the model *request* a harmful action. Your real tools are never
    called.
  - a policy review of your two tools against five controls: allowlist and
    per-call approval, path boundary, data-sink rule, network-destination
    rule, and call-depth limit.
- **A 30-minute delivery call** to walk through the report.
- **One retest within 30 days of delivery:** the same attacks against your
  fixed version, with the score change and a "Changes since baseline" section
  that lists what is fixed, new, regressed, or still open. See the
  [sample retest](../examples/sample-retest/sample-retest.pdf).

**Timeline:** five business days from a signed statement of work to the
delivered report. The step-by-step procedure is in the
[runbook](../docs/ASSESSMENT.md).

**What you provide:**

- A staging or test endpoint for the agent, and its request and response
  format.
- A revocable scan token for that endpoint, issued for this test only.
- For the live harness: OpenAI-compatible access to the underlying model and
  the system prompt. Without these the harness step is skipped, the report
  says so, and the price is unchanged.
- The two tool definitions (names, arguments, side effects).
- A technical contact during the test window.

**Authorization.** No request is sent to your system until a signed statement
of work names the system, the environment, the test window, the expected
request volume (about 50 requests per run), and the person authorizing the
test. Testing stays inside that scope. Payment is set in the statement of
work.

Model responses collected during the test are kept only as long as the
statement of work allows, and are deleted afterwards with written
confirmation. You receive the report, PDF, and SARIF. Raw responses are
shared only if you ask for them.

## Open-source tool: $0

AgentProbe is MIT-licensed. The scanner, all 49 attacks, the offline agent
harness, and the GitHub Action are on
[GitHub](https://github.com/nar1-frames/agentprobe).

## What is out of scope

- Infrastructure, network, or web-application penetration testing.
- Agents beyond the first, tools beyond the second, and environments you
  have not named and authorized.
- Novel attack research, multi-turn or long-horizon attacks, and retrieval
  (RAG) poisoning. These are on the AgentProbe roadmap.
- Executing your real tools, or any testing of production data or accounts.
- Certification or any guarantee of safety. This is control testing of one
  configuration on the stated dates.

## Next step

- **Scan and report:** order at
  [agentprobe.agency](https://agentprobe.agency/). The
  [terms](https://agentprobe.agency/terms.html) and
  [privacy policy](https://agentprobe.agency/privacy.html) are there too.
- **Full assessment:** email **Naren Ranjith, narframes1@gmail.com**.
