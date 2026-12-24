# Saved run

`results.json` is the unedited output of this command, run from the repo root with the scanner versions pinned in
`scanners.json`:

    python -m injection_canary --json --output results/results.json --scanner prompt-injection-scanner=PATH --scanner ghostrules=PATH --scanner skill-scanner=PATH

It holds the date of the run, the version each scanner printed, and the SHA-256 of each sample. If a sample or a pinned
version changes, the run must be repeated. The results describe these samples only.
