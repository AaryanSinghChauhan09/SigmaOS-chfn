# SigmaOS-chfn

chfn(1)-compatible finger information changer.

Part of the SigmaOS multi-repository component ecosystem.

## Usage

```sh
chfn [-f FULL_NAME] [-h HOME_PHONE] [-o OTHER] [-r ROOM]
     [-R CHROOT_DIR] [-w WORK_PHONE] [LOGIN]
chfn --extrausers ...   # operate on /var/lib/extrausers/passwd
chfn -u | --help
```

Changes the GECOS fields of a user's `/etc/passwd` entry. Non-root
users may only change their own entry, are restricted by the
`CHFN_RESTRICT` setting in `/etc/login.defs` (default `rwh`), and
authenticate through the PAM `chfn` service. With no field options the
tool prompts interactively for each permitted field.

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
