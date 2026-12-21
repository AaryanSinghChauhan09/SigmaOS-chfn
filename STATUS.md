# SigmaOS-chfn — Current Working & Connection Status

## Component

- **Name:** SigmaOS-chfn
- **Description:** chfn(1)-compatible finger information changer
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: Rust crate (`src/lib.rs` + `src/main.rs`), real working code — no stubs.
- Verification gates: `cargo build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
- Tests: 22 AAA-pattern integration tests under `tests/`.
- Differential verification: byte-identical stdout/stderr/exit status vs the reference `chfn` (shadow 4.13+dfsg1-4ubuntu3.2) across the full option/error surface: `--help`, all short/long options and abbreviations, `--extrausers`, getopt diagnostics (invalid/unrecognized/ambiguous/missing-arg/no-arg), `-R/--root` handling, nonexistent-user and extra-operand paths, `CHFN_RESTRICT` permission matrix (rwh/no/yes/frwh/w via custom login.defs), invalid-field and non-ASCII diagnostics, `-o` 80/81-byte boundary, fields-too-long (>80 total), GECOS `=`-field and multi-comma parsing, interactive prompts (empty/whitespace/values/overlong lines), and the full `/etc/passwd` GECOS rewrite including `passwd-` backup — verified inside a user+mount namespace chroot against the live binary.
- Faithful port of shadow `chfn.c` + `lib/fields.c` + `lib/getdef.c` + `lib/commonio.c` pwio: `process_root_flag`, permuting `getopt_long("f:h:o:r:R:uw:")`, Debian `--extrausers` patch (`EXTRAUSERS_OPT=100000`, `pw_setdbname` → `/var/lib/extrausers/passwd`), `may_change_field`/`check_perms`, `get_old_fields`/`copy_field` GECOS parsing, `new_fields`/`change_field` interactive prompts (fgets-200 semantics incl. whitespace-clears-field), `check_fields`/`valid_field` byte-wise C-locale checks, login.defs `def_table`/`knowndef_table` with once-only "configuration error - unknown item" diagnostics, and the pwio lock/backup/rename update.
- Known limitation: the post-PAM `/etc/passwd` write path requires the binary to be setuid-root (like the reference); unprivileged runs stop at `setuid(0)` with "Cannot change ID to root." exactly like a non-setuid reference build.

## Contract

- Provides:  `chfn`
- Depends on:
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Test evidence:** cargo test
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
