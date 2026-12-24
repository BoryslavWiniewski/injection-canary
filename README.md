# injection-canary

Runs existing prompt-injection scanners on labelled sample files and shows which kinds each one caught or missed; the samples cover only some kinds of injection, and not, for example, text in images and PDFs, instructions split across files, or content fetched later.

## Run

From the repo root (tested on Python 3.12), with one of the three scanners installed:

    python -m pip install ghostrules==0.6.1
    python -m injection_canary

Add `--json` for the result of every sample. Scanners that are not installed show as `not run`; `scanners.json` says how to install the other two.

## Credits

Lead: Borys. Design direction. Built with Claude.
