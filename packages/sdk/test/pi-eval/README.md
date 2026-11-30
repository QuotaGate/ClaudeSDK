# Prompt injection evaluation harness (Phase A skeleton)

This folder holds the deterministic suite from the QuotaGate prompt injection plan (WP9).
It checks effects in a mock environment, not model text. No model is called.

- `corpus.ts` is `QuotaGate-PI-Corpus-v0.1.0`, the development set. All data is synthetic.
- `harness.ts` runs each case through `guardTool` and records what executed.
- `pi-eval.test.ts` asserts gates G1–G3 on cases where a matching rule is configured.

Run it with `npm run eval:pi`. Set `PI_EVAL_REPORT=report.json` to write a JSON report.

Cases marked `configured: false` are known gaps. They are reported and never gated. Each
names the work package expected to close it, for example `WP5 in_context`.

The holdout set must not be stored in this repository. End-to-end runs with a live model
are not part of this suite.
