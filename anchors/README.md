# Anchors

An anchor is a small JSON file with the last `seq` and `row_hash` of one
election's hash chain:

```json
{
  "election_id": "election-1",
  "row_hash": "<64 hex characters>",
  "seq": 120
}
```

The hash chain alone is tamper-evident, but someone with full write access to
the database (a superuser) could change a vote and recompute the whole chain,
or cut off the last rows. All internal checks would still pass. An anchor that
is stored **outside** the database stops this: nothing up to the anchored row
can change without check 7 in `verify_chain.py` failing.

```
python verify_chain.py --election election-1 --write-anchor anchors/election-1.json
python verify_chain.py --election election-1 --anchor anchors/election-1.json
```

- `--write-anchor` only writes when all checks pass. If the file already
  exists, the old anchor is checked first, so an anchor can only move forward.
- Write a final anchor when an election closes. It works as a seal.

## Which anchors to commit

- Anchors from your own local test data are **not** committed: every group
  member has a different local database, so they only make sense on your PC.
  `.gitignore` therefore ignores `anchors/*.json`.
- Anchors for the **shared MVP database** (when Group A runs it) are committed
  on purpose with `git add -f anchors/<election>.json`. Send the final anchor
  of each election to the supervisor as well. Git history then shows every
  anchor that has existed.
