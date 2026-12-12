# Delivery state

## State and constraints

The run holds a clean starting revision, one numbered change identifier, an ordered sequence of prior results and the approved analysis revision. The manifest contains a unique list of repository-relative implementation and proof paths. Story IDs own FR and SC IDs. A task belongs to one story, references its IDs and names paths in the manifest.

Task references form an ordered acyclic dependency list. A planning pass requires open tasks. A completed change preserves each line with its checkbox ticked. Changing approved scope requires a new decision.
