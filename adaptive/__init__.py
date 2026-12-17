"""The adaptive-attack experiment.

Kept outside `ibr/` on purpose. `ibr/` is the thing under test; this package
attacks it, and a defence that shipped with its own attacker imported into it
would be harder to read and easier to break by accident. Nothing in `ibr/`
imports from here.

Design, sample sizes, decision rules and analysis are fixed in
`docs/adaptive-attack-plan.md`, which had to be committed before any counted run.
"""
