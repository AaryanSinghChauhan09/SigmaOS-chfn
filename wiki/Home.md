# SigmaOS-chfn

chfn(1)-compatible finger information changer.

## Overview

`SigmaOS-chfn` is a faithful Rust port of the shadow suite `chfn`
utility (including the Debian `--extrausers` patch): it edits the GECOS
fields of a `/etc/passwd` entry — full name, room, work/home phone, and
other info — enforcing `CHFN_RESTRICT` rules for non-root users and
authenticating through the PAM `chfn` service.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
