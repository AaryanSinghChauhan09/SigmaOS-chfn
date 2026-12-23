# AGENTS.md — SigmaOS-chfn

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Rules

- GPL-3.0-or-later. SigmaOS identity only; no upstream project references.
- No hardcoded secrets — env vars or secret manager only.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  tool where applicable.
- `unsafe` is confined to FFI blocks (getpwnam_r/getpwuid_r, usershell,
  lckpwdf, PAM, chroot/setuid).

## Component notes

- chfn(1)-compatible GECOS/finger-information changer (shadow 4.13 +
  Debian extrausers patches): `chfn [-f FULL] [-h HOMEPHONE] [-o OTHER]
  [-r ROOM] [-R DIR] [-w WORKPHONE] [--extrausers] [LOGIN]`,
  process_root_flag pre-scan, permuting getopt_long("f:h:o:r:R:uw:"),
  CHFN_RESTRICT field permissions from /etc/login.defs (def_table /
  knowndef_table with once-only unknown-item diagnostics), get_old_fields
  / copy_field GECOS parsing ('=' fields -> slop), interactive
  change_field prompts (fgets-200, whitespace clears field),
  valid_field byte-wise C-locale checks, PAM "chfn" service auth, and
  the pwio /etc/passwd update (passwd.PID->passwd.lock, passwd-
  backup, passwd+ rename, lckpwdf). `--extrausers` switches the passwd
  dbname to /var/lib/extrausers/passwd.

## Repository Skill

- Read `.agents/skills/sigmaos-chfn-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
