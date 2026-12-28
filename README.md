# Core4 autoswap

Tracks four active Core4 repositories and proposes rotations from an ordered
backlog. See [DESIGN.md](DESIGN.md) for the clearance rules and
[BOARD.md](BOARD.md) for the current board.

Python 3.10 or newer. No third-party Python dependencies. Python 3.11+ uses
`tomllib`; Python 3.10 uses a built-in parser for the roster's TOML subset.
Cryptographic provenance verification uses the GitHub CLI.

```bash
python3 scripts/check_clearance.py --validate
python3 scripts/check_clearance.py --dry-run --output-json /tmp/core4-plan.json
python3 scripts/check_clearance.py --apply --write-board BOARD.md --output-json /tmp/core4-plan.json
python3 scripts/check_clearance.py --render-board
python3 scripts/check_clearance.py --check-board
python3 -m unittest discover -s tests -v
```

`--apply` changes local files only. Use `--save-snapshot PATH` to save collected
evidence and `--snapshot PATH` to evaluate it offline.

Live reads use `GH_TOKEN`, `GITHUB_TOKEN`, or `GITHUB_PUSH_TOKEN`, in that order.
The workflow publishes proposals through `scripts/publish_plan.py`; that
publisher is also a dry run unless `--execute` is supplied.
