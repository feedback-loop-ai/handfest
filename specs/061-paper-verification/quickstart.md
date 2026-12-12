# Quickstart · Review manuscript evidence through publication gates

## Setup

Compile locally with Brokkr. This checks recipe composition only. An actual publication run additionally depends on manuscript tools, link availability and panel access.

Run from the root of the [recorded revision](repos.yaml).

```bash
brokkr library compile --bundle .brokkr/recipes/arxiv-paper-verify
```

## Expected results

- The default paths refer to Paper 2 and a successful reproduction check admits the revision to review.
- Only a clean review can enter ship from the panel.

The local recipe inspection passed. This confirms composition and policy resolution. The run did not dispatch agents.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`.brokkr/recipes/arxiv-paper-verify/bundle.json`](../../.brokkr/recipes/arxiv-paper-verify/bundle.json) | Configuration | `8c38fc6` |
| [`.brokkr/agents/charters/paper-review-arxiv-qa.md`](../../.brokkr/agents/charters/paper-review-arxiv-qa.md) | Reference | `d1969f8` |
| [`.brokkr/agents/charters/paper-review-chief.md`](../../.brokkr/agents/charters/paper-review-chief.md) | Reference | `8c38fc6` |
| [`.brokkr/agents/charters/paper-review-citations.md`](../../.brokkr/agents/charters/paper-review-citations.md) | Reference | `dbda42e` |
| [`.brokkr/agents/charters/paper-review-code.md`](../../.brokkr/agents/charters/paper-review-code.md) | Reference | `dbda42e` |
| [`.brokkr/agents/charters/paper-review-proofs.md`](../../.brokkr/agents/charters/paper-review-proofs.md) | Reference | `dbda42e` |
| [`.brokkr/agents/charters/paper-revise.md`](../../.brokkr/agents/charters/paper-revise.md) | Reference | `dbda42e` |
| [`.brokkr/agents/paper-review-arxiv-astra.json`](../../.brokkr/agents/paper-review-arxiv-astra.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-arxiv-fable.json`](../../.brokkr/agents/paper-review-arxiv-fable.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-arxiv-neon.json`](../../.brokkr/agents/paper-review-arxiv-neon.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-arxiv-qwen.json`](../../.brokkr/agents/paper-review-arxiv-qwen.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-chief-astra.json`](../../.brokkr/agents/paper-review-chief-astra.json) | Configuration | `8c38fc6` |
| [`.brokkr/agents/paper-review-citations-astra.json`](../../.brokkr/agents/paper-review-citations-astra.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-citations-fable.json`](../../.brokkr/agents/paper-review-citations-fable.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-citations-neon.json`](../../.brokkr/agents/paper-review-citations-neon.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-citations-qwen.json`](../../.brokkr/agents/paper-review-citations-qwen.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-code-astra.json`](../../.brokkr/agents/paper-review-code-astra.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-code-fable.json`](../../.brokkr/agents/paper-review-code-fable.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-code-neon.json`](../../.brokkr/agents/paper-review-code-neon.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-code-qwen.json`](../../.brokkr/agents/paper-review-code-qwen.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-proofs-astra.json`](../../.brokkr/agents/paper-review-proofs-astra.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-proofs-fable.json`](../../.brokkr/agents/paper-review-proofs-fable.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-proofs-neon.json`](../../.brokkr/agents/paper-review-proofs-neon.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-review-proofs-qwen.json`](../../.brokkr/agents/paper-review-proofs-qwen.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-revise-fable.json`](../../.brokkr/agents/paper-revise-fable.json) | Configuration | `8236088` |
| [`.brokkr/agents/paper-revise-neon.json`](../../.brokkr/agents/paper-revise-neon.json) | Configuration | `d1969f8` |
| [`.brokkr/recipes/arxiv-paper-verify/drivers/dashscope-qwen4-max.yml`](../../.brokkr/recipes/arxiv-paper-verify/drivers/dashscope-qwen4-max.yml) | Configuration | `d1969f8` |
| [`.brokkr/recipes/arxiv-paper-verify/paper-target.env`](../../.brokkr/recipes/arxiv-paper-verify/paper-target.env) | Implementation and checks | `dbda42e` |
| [`.brokkr/recipes/arxiv-paper-verify/policy.json`](../../.brokkr/recipes/arxiv-paper-verify/policy.json) | Implementation and checks | `8c38fc6` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/build-pdf.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/build-pdf.sh) | Implementation | `dbda42e` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/check-hygiene.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/check-hygiene.sh) | Implementation | `dbda42e` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/check-links.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/check-links.sh) | Implementation | `dbda42e` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/parse-bib.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/parse-bib.sh) | Implementation | `dbda42e` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/ship-seat.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/ship-seat.sh) | Implementation | `8236088` |
| [`.brokkr/recipes/arxiv-paper-verify/scripts/verify-repro.sh`](../../.brokkr/recipes/arxiv-paper-verify/scripts/verify-repro.sh) | Implementation | `8236088` |
| [`.brokkr/recipes/arxiv-paper-verify/venues/arxiv-cs.md`](../../.brokkr/recipes/arxiv-paper-verify/venues/arxiv-cs.md) | Reference | `5fe6b5b` |
| [`docs/paper/README.md`](../../docs/paper/README.md) | Reference | `d1969f8` |
| [`docs/paper/handfest-ricardian-mandates.pdf`](../../docs/paper/handfest-ricardian-mandates.pdf) | Reference | `d1969f8` |
| [`docs/paper/handfest-ricardian-mandates.tex`](../../docs/paper/handfest-ricardian-mandates.tex) | Reference | `d1969f8` |
| [`docs/paper/references.bib`](../../docs/paper/references.bib) | Reference | `d1969f8` |
| [`docs/paper2/README.md`](../../docs/paper2/README.md) | Reference | `dbda42e` |
| [`docs/paper2/handfest-systems-ceremony.pdf`](../../docs/paper2/handfest-systems-ceremony.pdf) | Reference | `dbda42e` |
| [`docs/paper2/handfest-systems-ceremony.tex`](../../docs/paper2/handfest-systems-ceremony.tex) | Reference | `dbda42e` |
| [`docs/paper2/references.bib`](../../docs/paper2/references.bib) | Reference | `dbda42e` |
| [`docs/research/README.md`](../../docs/research/README.md) | Reference | `e87afed` |
