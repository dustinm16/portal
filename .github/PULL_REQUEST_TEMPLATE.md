## What this changes and why


## How it was checked

- [ ] A test fails without the change and passes with it
- [ ] `flake8 --select=E9,F63,F7,F82` is clean
- [ ] `tools/stage_smoke.py` passes (for changes to the server)

## For operators

- [ ] No new outbound request from the server and no new third-party request from members' browsers, or it is described above
- [ ] Nothing an operator has to do when updating, or the upgrade-notes lines are included
- [ ] Going back to the previous release still works, or what happens is described above
