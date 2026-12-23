# Handfest Paper 2 (`docs/paper2/`)

LaTeX source and compiled PDF of

> *From Ricardian Mandates to Hardware-Backed Enforcement: Out-of-Band WYSIWYS Ceremonies, Cryptographic Revocation, and External Witnessing for Autonomous AI Agents*
> Valentin Yanakiev

This companion paper describes the nine-crate system and its evaluation at `33e9605`. We plan to submit to arXiv (`cs.CR`, with a cross-listing in `cs.AI`).

This manuscript is not yet on arXiv. [We’re looking for an endorser](../../README.md#research).

## Building

```bash
tectonic -X compile docs/paper2/handfest-systems-ceremony.tex --outdir docs/paper2
```

## Reproducing Benchmarks

```bash
bash scripts/run-paper2-benchmarks.sh
```
