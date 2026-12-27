# PR policy checker

`check.py` reads a GitHub PR event and two fetched Git commits. It never checks out or executes code from the PR. The workflow runs from trusted default-branch configuration with read-only permissions on a GitHub-hosted runner. It fetches Git objects from `Xplo8E/Liter8` (including fork PRs through `refs/pull/N/head`) and executes only the checker from `main`. No third-party action or secret is used.

Local entry point, after fetching the PR's base and head commits:

```sh
python3 policy/check.py objective --event /path/to/pr-event.json --repo .
python3 policy/check.py advisory --event /path/to/pr-event.json --repo .
python3 -m unittest discover -s policy -p 'test_*.py'
```

The required `policy / objective` check blocks wrong PR bases, a `main` PR not sourced from this repository's exact `dev` ref, newly added paths matching the project's named generated/cache paths or unmistakable firmware/ticket artifacts, newly introduced trailing whitespace or space-before-tab indentation, and complete unresolved conflict-marker blocks in changed UTF-8 text. It checks renamed destinations and permits deletions. Markdown's two-space hard break is allowed. Changed binary/non-UTF-8 content and submodule pins are reported as skipped for text checks; fixture data with uncertain whitespace or marker examples is advisory. A missing base SHA or incomplete Git diff fails clearly.

The non-required `policy / duplication advisory` compares six-line exact code blocks touching added/changed lines against both the merge-base and the PR head. It reports growth in the number of copies with both locations, so untouched legacy copies and whole-file moves are not findings. It skips `vendor/`, `payloads/`, generated files, firmware fixtures, non-code docs and code files over 512 KB. Exact matching misses small or rewritten duplicates and can flag intentional similarity; a reviewer decides whether sharing code would help. It also asks for explicit review when policy files change. If its comparison is unavailable, it says so rather than claiming a clean result.

Only `policy / objective` is proposed as a required status. Neither job runs product code. The workflow has no path filter, and `edited` reruns the check after a base change. The repository currently has no merge queue rule; add and observe a `merge_group` check before enabling a queue. Because `pull_request_target` loads workflow configuration from default `main`, these live checks become available only after the reviewed governance bootstrap reaches `main`.
