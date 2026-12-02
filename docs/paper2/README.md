# Handfest Paper 2 (`docs/paper2/`)

LaTeX source and compiled PDF of

> *From Ricardian Mandates to Hardware-Backed Enforcement: Out-of-Band WYSIWYS Ceremonies, Cryptographic Revocation, and External Witnessing for Autonomous AI Agents*
> Valentin Yanakiev

intended for arXiv (`cs.CR`, cross-listed `cs.AI`). This companion paper describes the complete 9-crate Handfest system and empirical evaluation at frozen commit `33e9605`.

## Building

```bash
tectonic -X compile docs/paper2/handfest-systems-ceremony.tex --outdir docs/paper2
```

## Reproducing Benchmarks

```bash
bash scripts/run-paper2-benchmarks.sh
```
