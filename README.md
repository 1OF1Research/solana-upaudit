# upaudit — offline Solana account & program safety auditor

A single-file Rust tool (standard library only, no crates, no network) that
audits an exported snapshot of Solana accounts and flags the safety
conditions developers most often ship by accident:

| Rule | Severity | What it catches |
|---|---|---|
| R1 | CRITICAL | Executable account whose owner is not a BPF loader |
| R2 | HIGH | Upgradeable program whose ProgramData still has an upgrade authority set |
| R3 | HIGH | Token mint that still has a mint authority (supply can grow) |
| R4 | HIGH | Account below the rent-exempt minimum for its data size |
| R5 | MEDIUM | Token mint that still has a freeze authority |
| R6 | MEDIUM | System-program-owned account carrying data |
| R7 | MEDIUM | Upgradeable program whose ProgramData is missing from the snapshot — an explicit blind-spot finding, so a partial export can never read as "safe" |

## Why

Teams routinely export account state while debugging and then eyeball it.
The dangerous states — a live upgrade authority, a live mint authority, an
account one lamport under rent exemption — are all invisible in raw JSON.
upaudit turns the export into a short, severity-sorted findings list with a
CI-friendly exit code, fully offline: no RPC key, no wallet, no chain access.

## Build

```sh
rustc --edition=2021 -Dwarnings -O src/main.rs -o upaudit
rustc --edition=2021 -Dwarnings --test src/main.rs -o upaudit-test && ./upaudit-test
```

## Use

```sh
upaudit <snapshot.json> [--json] [--fail-on MEDIUM|HIGH|CRITICAL]
```

Exit 0: no finding at or above the fail-on level (default HIGH).
Exit 1: at least one finding at or above it. Exit 2: input unreadable or malformed.

## Snapshot format

A JSON array (or an object with an `accounts` array) of account records:

```json
{
  "pubkey": "...", "owner": "...", "lamports": 1461600, "data_len": 82,
  "executable": false, "kind": "mint",
  "mint_authority": null, "freeze_authority": null
}
```

`kind` is one of `program`, `programdata`, `mint`, `token_account`, `plain`.
Program records carry `programdata` (the linked ProgramData pubkey);
ProgramData records carry `upgrade_authority` (string or null); mint records
carry `mint_authority` and `freeze_authority` (string or null). Producers: any
exporter that maps RPC `getAccountInfo` / `getProgramAccounts` output plus the
decoded authority fields into this shape. Fixtures in `fixtures/` are
synthetic (invented pubkeys), used only for tests.

## Constants

Rent-exempt minimum = `(data_len + 128) * 3_480 * 2` lamports — 3,480
lamports per byte-year, the 2.0-year exemption threshold, and the 128-byte
account header overhead, per Solana's rent defaults. Loader and system
program IDs are the canonical mainnet addresses.

## Known limits (sensitivity)

- R2/R3/R5 see an authority pubkey, not its nature: a Squads multisig
  authority and a single hot key look identical in a snapshot. A finding
  means "authority still exists — review who holds it", never "proven
  single-key control".
- R4 flags any funded account under the minimum, including wallets that are
  legitimately mid-flow; it is a review trigger, not a fault verdict.
- The auditor is only as complete as the export; R7 exists so a missing
  ProgramData entry surfaces as a finding instead of silent coverage.
- Token-2022 extensions, stake, vote and config accounts are out of scope
  for v0.1; unknown kinds are audited by the generic rules (R1, R4, R6) only.

## Licence

MIT (see LICENSE).
