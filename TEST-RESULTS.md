# Test results — upaudit v0.1 (2026-12-17, Muse VM, rustc edition 2021, -Dwarnings)

## Unit tests (embedded, `rustc --test`)

8 passed, 0 failed:

- rent_formula_matches_known_values — 0 bytes → 890,880; 82-byte mint → 1,461,600; 165-byte token account → 2,039,280 lamports
- clean_snapshot_has_no_findings
- upgrade_authority_set_is_high
- executable_with_wrong_owner_is_critical
- below_rent_is_flagged_and_boundary_is_exact (one lamport under the minimum flags; at the minimum it does not)
- unlinked_programdata_is_a_blind_spot_finding
- parser_rejects_trailing_garbage
- empty_snapshot_is_clean

## Fixture runs (compiled binary, exit codes read back)

- `fixtures/clean.json` → "3 account(s), 0 finding(s)", exit 0
- `fixtures/risky.json` → 7 findings (1 CRITICAL R1, 3 HIGH R2/R3/R4, 3 MEDIUM R5/R7/R6), exit 1
- `fixtures/risky.json --json` → same 7 findings as one JSON object, exit 1
- `fixtures/risky.json --fail-on CRITICAL` → exit 1 (the R1 critical is present)
- `fixtures/malformed.json` → error "malformed JSON … unexpected byte at offset 25", exit 2, no panic
- missing file → error "cannot read", exit 2, no panic

## Failures and sensitivity found while building

- First build attempt in a bare shell failed: `rustc: command not found` —
  the toolchain lives in `~/.cargo/bin`, off the default PATH for this
  shell. Recorded so the next run exports PATH first. Not a code fault.
- Sensitivity: R2/R3/R5 cannot distinguish a multisig authority from a
  single key in a snapshot (documented in README "Known limits").
- Sensitivity: R4 is exact at the boundary (tested at minimum − 1 and at
  the minimum) and will also flag legitimately transient under-funded
  accounts; wording in findings stays a review trigger.
- Sensitivity: the JSON parser is a minimal subset (no surrogate-pair
  combining beyond replacement-char fallback); malformed input exits 2
  rather than panicking, proven by the malformed fixture.
