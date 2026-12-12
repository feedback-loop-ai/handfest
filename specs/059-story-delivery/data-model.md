# Data model · Deliver a prepared story with independent reviews

## State and constraints

- The Codex-heavy implementation uses Sol at high effort. Correctness uses Sol at medium, adversarial review uses Carbon at high with Fable fallback and the chief uses Astra 6.3 at medium with Sol fallback.
- At three implementation visits, residuals above medium stop and medium calls for an operator ruling. Low residuals can proceed flagged. A dirty tree stops close-out.

## Observable transitions

- **US1** · Given a story with acceptance criteria, when I select the Codex-heavy recipe, then Sol implements and another Sol session checks correctness alongside Carbon, with Astra judging.
- **US2** · Given work returning from verification or protected review, when the retry allowance is consumed or the reviewed revision moves, then the recipe stops, requests a ruling or repeats review according to the applicable rule.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
