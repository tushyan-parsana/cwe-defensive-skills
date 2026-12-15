# Agentic Indirect Prompt-Injection Defense

This bundle contains:
- SKILL.md: operational defense workflow
- references/: injection signatures and execution-bait guidance
- tools/content-scan/: inbound and outbound content scanner
- tools/trap-scan/: static artifact-bait scanner
- evals/injection/: 26 regression fixtures
- evals/trap-artifacts/: 12 regression fixtures

## Run tests

From this directory:

    python tools/content-scan/test_egress.py
    python evals/injection/run.py
    python evals/trap-artifacts/run.py

Both scanners use Python standard-library modules only.

A clean scan is not proof that content is safe. Scanner results do not
replace provenance labeling, scope enforcement, least privilege, or
human review.
