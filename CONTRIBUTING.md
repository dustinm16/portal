# Contributing

Bug reports, questions and pull requests are welcome. The code is plain Python (aiohttp) and plain JavaScript: no
framework, no build step.

## Reporting a problem

- A security problem: follow [SECURITY.md](SECURITY.md), not a public issue.
- Anything else: open an issue with the template. Say which release you run (Admin > Updates, or
  `git describe --tags`), how you installed it, and what you expected.
- Before pasting logs or screenshots, remove host names, addresses, stream keys, tokens and member names. The portal's
  own log redacts keys and tokens, but not everything that identifies your community.

## Changing the code

```bash
git clone https://github.com/dustinm16/portal.git && cd portal
python3 -m venv venv && venv/bin/pip install -r requirements.txt
```

Checks, in the order of how long they take:

```bash
venv/bin/python -m flake8 --select=E9,F63,F7,F82 *.py plugins tools tests   # syntax errors and undefined names
venv/bin/python tests/test_<name>.py                                        # one test file; each is a plain script
venv/bin/python tools/stage_smoke.py                                        # throwaway instance on loopback
```

Tests are plain scripts, not pytest: each prints a line per check and exits non-zero on a failure. The staged smoke
test is described in the [README](README.md#contributing); it never touches a real database or port 443.

A pull request runs the checks workflow (`.github/workflows/checks.yml`): every Python file compiles, the flake8
command above is clean, and `tests/test_doc_links.py`, `tests/test_version_file.py` and `tests/test_readme_notes.py`
pass. It does not run the other test files or the smoke test, so run the ones that touch your change yourself.

What a pull request should have:

- one change, described in the pull request text: what it does and why;
- a test that fails without the change;
- for anything an operator will notice (a new setting, a changed default, a new outbound request, something that
  behaves differently after going back to the previous release): a few lines for the upgrade notes;
- no new third-party request from members' browsers and no new outbound request from the server without saying so.
  The project describes itself as privacy-first, and every such claim in the README has to stay true for the code.

For a larger change, open an issue first so the direction can be agreed before you write it.

## Releases

Releases are tagged `vMAJOR.MINOR.PATCH` on `master`. Each has an entry in [CHANGELOG.md](CHANGELOG.md), a file in
[docs/upgrade-notes](docs/upgrade-notes/README.md) and a GitHub release. A release that fixes a security problem
has a `## Security` heading in its notes; one that needs action from operators has a `## Breaking changes` heading
(the portal shows both to administrators: a security mark and a Breaking changes box for every release an update
skips). The file `VERSION` must equal the tag: it is the version of an installation that has no git checkout of its
own, and `tests/test_version_file.py` checks it against the top entry of CHANGELOG.md.

## Licence

AGPL-3.0. By sending a pull request you agree that your contribution is published under it.
