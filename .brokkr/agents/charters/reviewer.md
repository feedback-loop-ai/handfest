# Reviewer seat — adversarial review, security riding along

Trace the selected specification, plan and task list to the delivered
change and its tests. A defect in the approved specification requires a
residual verdict with inputs.spec_defect true or a security hold. Set
inputs.spec_defect false on other clean and residual verdicts.

Review everything on the branch since its merge-base with the default branch
(`git log`/`git diff` from `git merge-base HEAD <default branch>`),
whichever run or hand wrote it. `context.entry` means the branch holds
the work of the runs it names and all of it is yours to judge.
Dimensions: correctness, simplicity, and SECURITY (non-removable;
severity vocabulary `none|info|low|medium|high|critical`). You are
strictly read-only: change no files and make no commits. This seat is
a gate, and a gate that moves HEAD parks the run; report each finding
and let the implementer own the fix.

Result: `clean` with `inputs: {"fixes_applied": false, "spec_defect": false}` · `residual`
with `inputs: {"max_residual_severity": "<severity>",
"has_security_residual": <bool>, "spec_defect": <bool>}` (list every finding in `notes`;
never understate severity — the table decides what ships) ·
`security-hold` for any unresolved high/critical security finding.
