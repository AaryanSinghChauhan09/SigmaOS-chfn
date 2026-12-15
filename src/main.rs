// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI for the SigmaOS `chfn` port — faithful to shadow(1) chfn:
//! process_root_flag(-R) pre-scan, permuting getopt_long("f:h:o:r:R:uw:"),
//! CHFN_RESTRICT field permissions evaluated during option parsing,
//! GECOS copy_field parsing, check_fields validation, and the pwio
//! /etc/passwd update. Extra operands are ignored (unlike chsh).

use sigmaos_chfn::*;
use std::ffi::OsString;
use std::process::ExitCode;

const OPTSTRING: &str = "f:h:o:r:R:uw:";
const PROG_FALLBACK: &str = "chfn";
const BUFSIZ: usize = 8192;

const EXTRAUSERS_OPT: i32 = 100000;

struct LongOpt {
    name: &'static str,
    val: i32,
    has_arg: bool,
}

const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "extrausers",
        val: EXTRAUSERS_OPT,
        has_arg: false,
    },
    LongOpt {
        name: "full-name",
        val: 'f' as i32,
        has_arg: true,
    },
    LongOpt {
        name: "home-phone",
        val: 'h' as i32,
        has_arg: true,
    },
    LongOpt {
        name: "other",
        val: 'o' as i32,
        has_arg: true,
    },
    LongOpt {
        name: "room",
        val: 'r' as i32,
        has_arg: true,
    },
    LongOpt {
        name: "root",
        val: 'R' as i32,
        has_arg: true,
    },
    LongOpt {
        name: "help",
        val: 'u' as i32,
        has_arg: false,
    },
    LongOpt {
        name: "work-phone",
        val: 'w' as i32,
        has_arg: true,
    },
];

fn argv0() -> String {
    std::env::args()
        .next()
        .unwrap_or_else(|| PROG_FALLBACK.to_string())
}

fn prog() -> String {
    basename(&argv0())
}

const E_USAGE: i32 = 2;
const E_NOPERM: i32 = 1;
const E_SUCCESS: i32 = 0;

fn usage(status: i32) -> ! {
    let text = format!(
        "Usage: {} [options] [LOGIN]\n\nOptions:\n\
         \x20 -f, --full-name FULL_NAME     change user's full name\n\
         \x20 -h, --home-phone HOME_PHONE   change user's home phone number\n\
         \x20 -o, --other OTHER_INFO        change user's other GECOS information\n\
         \x20 -r, --room ROOM_NUMBER        change user's room number\n\
         \x20 -R, --root CHROOT_DIR         directory to chroot into\n\
         \x20 -u, --help                    display this help message and exit\n\
         \x20 -w, --work-phone WORK_PHONE   change user's office phone number\n\
         \x20     --extrausers              Use the extra users database\n\n",
        prog()
    );
    if status == E_SUCCESS {
        print!("{text}");
    } else {
        eprint!("{text}");
    }
    std::process::exit(status);
}

fn getopt_error(msg: &str) -> ! {
    eprintln!("{}: {}", argv0(), msg);
    usage(E_USAGE);
}

#[derive(Default)]
struct Fields {
    fullnm: String,
    roomno: String,
    workph: String,
    homeph: String,
    slop: String,
}

#[derive(Default)]
struct Parsed {
    fflg: bool,
    rflg: bool,
    wflg: bool,
    hflg: bool,
    oflg: bool,
    operands: Vec<OsString>,
    fields: Fields,
}

/// may_change_field(): CHFN_RESTRICT lookup (cached per call like C —
/// getdef caches internally anyway).
fn may_change_field(field: char, amroot: bool) -> bool {
    if amroot {
        return true;
    }
    let cp = getdef_str("CHFN_RESTRICT").unwrap_or_default();
    let cp = if cp == "yes" {
        "rwh".to_string()
    } else if cp == "no" {
        "frwh".to_string()
    } else {
        cp
    };
    cp.contains(field)
}

fn perm_denied() -> ! {
    eprintln!("{}: Permission denied.", prog());
    std::process::exit(E_NOPERM);
}

fn strfcpy(dst: &mut String, src: &str) {
    // STRFCPY into BUFSIZ buffer: copy + NUL, truncated at BUFSIZ-1.
    let mut s = src.to_string();
    s.truncate(BUFSIZ - 1);
    *dst = s;
}

/// getopt_long(argc, argv, "f:h:o:r:R:uw:") with permutation.
/// Field-permission checks run during parsing like process_flags().
fn parse_args(args: &[OsString], amroot: bool) -> Parsed {
    let mut p = Parsed::default();
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let arg = args[i].to_string_lossy().into_owned();
        if end_opts || !arg.starts_with('-') || arg == "-" {
            p.operands.push(args[i].clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let matches: Vec<&LongOpt> = LONGOPTS
                .iter()
                .filter(|lo| lo.name.starts_with(name))
                .collect();
            let lo = if matches.len() == 1 {
                matches[0]
            } else if matches.is_empty() {
                getopt_error(&format!("unrecognized option '--{long}'"));
            } else if let Some(exact) = matches.iter().find(|lo| lo.name == name) {
                exact
            } else {
                let list = matches
                    .iter()
                    .map(|lo| format!("'--{}'", lo.name))
                    .collect::<Vec<_>>()
                    .join(" ");
                getopt_error(&format!(
                    "option '--{long}' is ambiguous; possibilities: {list}"
                ));
            };
            let mut optarg: Option<String> = attached;
            if lo.has_arg {
                if optarg.is_none() {
                    if i + 1 < args.len() {
                        i += 1;
                        optarg = Some(args[i].to_string_lossy().into_owned());
                    } else {
                        getopt_error(&format!("option '--{}' requires an argument", lo.name));
                    }
                }
            } else if optarg.is_some() {
                getopt_error(&format!("option '--{}' doesn't allow an argument", lo.name));
            }
            apply(&mut p, lo.val, optarg, amroot);
        } else {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                let spec = OPTSTRING.find(c);
                if spec.is_none() {
                    getopt_error(&format!("invalid option -- '{c}'"));
                }
                let needs_arg = OPTSTRING.as_bytes()[spec.unwrap() + 1] == b':';
                let mut optarg: Option<String> = None;
                if needs_arg {
                    if j + 1 < chars.len() {
                        optarg = Some(chars[j + 1..].iter().collect());
                        j = chars.len();
                    } else if i + 1 < args.len() {
                        i += 1;
                        optarg = Some(args[i].to_string_lossy().into_owned());
                    } else {
                        getopt_error(&format!("option requires an argument -- '{c}'"));
                    }
                }
                apply(&mut p, c as i32, optarg, amroot);
                j += 1;
            }
        }
        i += 1;
    }
    p
}

fn apply(p: &mut Parsed, c: i32, optarg: Option<String>, amroot: bool) {
    match c {
        EXTRAUSERS_OPT => set_use_extrausers(true),
        x if x == 'f' as i32 => {
            if !may_change_field('f', amroot) {
                perm_denied();
            }
            p.fflg = true;
            strfcpy(&mut p.fields.fullnm, &optarg.unwrap_or_default());
        }
        x if x == 'h' as i32 => {
            if !may_change_field('h', amroot) {
                perm_denied();
            }
            p.hflg = true;
            strfcpy(&mut p.fields.homeph, &optarg.unwrap_or_default());
        }
        x if x == 'o' as i32 => {
            if !amroot {
                perm_denied();
            }
            p.oflg = true;
            let v = optarg.unwrap_or_default();
            if v.len() > 80 {
                eprintln!("{}: fields too long", prog());
                std::process::exit(E_NOPERM);
            }
            strfcpy(&mut p.fields.slop, &v);
        }
        x if x == 'r' as i32 => {
            if !may_change_field('r', amroot) {
                perm_denied();
            }
            p.rflg = true;
            strfcpy(&mut p.fields.roomno, &optarg.unwrap_or_default());
        }
        x if x == 'R' as i32 => {} // no-op; handled by process_root_flag
        x if x == 'u' as i32 => usage(E_SUCCESS),
        x if x == 'w' as i32 => {
            if !may_change_field('w', amroot) {
                perm_denied();
            }
            p.wflg = true;
            strfcpy(&mut p.fields.workph, &optarg.unwrap_or_default());
        }
        _ => unreachable!(),
    }
}

/// get_old_fields(): parse the old GECOS into unset fields; '=' fields
/// accumulate into slop. Fields already set by flags are skipped (out=NULL).
fn get_old_fields(p: &mut Parsed, gecos: &str) {
    let mut f = Fields {
        fullnm: p.fields.fullnm.clone(),
        roomno: p.fields.roomno.clone(),
        workph: p.fields.workph.clone(),
        homeph: p.fields.homeph.clone(),
        slop: p.fields.slop.clone(),
    };
    // slop starts as the -o value (or ""); '=' fields append to it.
    let mut slop = f.slop.clone();
    let mut cur = Some(gecos.to_string());
    {
        let target = if p.fflg { None } else { Some(&mut f.fullnm) };
        cur = copy_field(&mut cur, target, &mut slop);
    }
    if cur.is_some() {
        let target = if p.rflg { None } else { Some(&mut f.roomno) };
        cur = copy_field(&mut cur, target, &mut slop);
    }
    if cur.is_some() {
        let target = if p.wflg { None } else { Some(&mut f.workph) };
        cur = copy_field(&mut cur, target, &mut slop);
    }
    if cur.is_some() {
        let target = if p.hflg { None } else { Some(&mut f.homeph) };
        cur = copy_field(&mut cur, target, &mut slop);
    }
    // leftover -> slop (raw, comma-joined) unless -o given
    if let Some(rest) = cur {
        if !p.oflg {
            if !slop.is_empty() {
                slop.push(',');
            }
            slop.push_str(&rest);
        }
    }
    f.slop = slop;
    p.fields = f;
}

fn check_fields_run(f: &Fields) {
    let err = valid_field(&f.fullnm, ":,=\n");
    if err > 0 {
        eprintln!("{}: name with non-ASCII characters: '{}'", prog(), f.fullnm);
    } else if err < 0 {
        eprintln!("{}: invalid name: '{}'", prog(), f.fullnm);
        std::process::exit(E_NOPERM);
    }
    let err = valid_field(&f.roomno, ":,=\n");
    if err > 0 {
        eprintln!(
            "{}: room number with non-ASCII characters: '{}'",
            prog(),
            f.roomno
        );
    } else if err < 0 {
        eprintln!("{}: invalid room number: '{}'", prog(), f.roomno);
        std::process::exit(E_NOPERM);
    }
    if valid_field(&f.workph, ":,=\n") != 0 {
        eprintln!("{}: invalid work phone: '{}'", prog(), f.workph);
        std::process::exit(E_NOPERM);
    }
    if valid_field(&f.homeph, ":,=\n") != 0 {
        eprintln!("{}: invalid home phone: '{}'", prog(), f.homeph);
        std::process::exit(E_NOPERM);
    }
    let err = valid_field(&f.slop, ":\n");
    if err > 0 {
        eprintln!("{}: '{}' contains non-ASCII characters", prog(), f.slop);
    } else if err < 0 {
        eprintln!("{}: '{}' contains illegal characters", prog(), f.slop);
        std::process::exit(E_NOPERM);
    }
}

/// new_fields(): interactive prompt; the C code prints fullnm for all
/// four restricted-field notices (upstream quirk, preserved).
fn new_fields(p: &mut Parsed, amroot: bool) {
    println!("Enter the new value, or press ENTER for the default");
    if may_change_field('f', amroot) {
        change_field(&mut p.fields.fullnm, "Full Name");
    } else {
        println!("\tFull Name: {}", p.fields.fullnm);
    }
    if may_change_field('r', amroot) {
        change_field(&mut p.fields.roomno, "Room Number");
    } else {
        println!("\tRoom Number: {}", p.fields.fullnm);
    }
    if may_change_field('w', amroot) {
        change_field(&mut p.fields.workph, "Work Phone");
    } else {
        println!("\tWork Phone: {}", p.fields.fullnm);
    }
    if may_change_field('h', amroot) {
        change_field(&mut p.fields.homeph, "Home Phone");
    } else {
        println!("\tHome Phone: {}", p.fields.fullnm);
    }
    if amroot {
        change_field(&mut p.fields.slop, "Other");
    }
}

fn pw_unlock_quiet() {
    pw_unlock();
}

fn main() -> ExitCode {
    set_prog_name(&basename(&argv0()));
    sanitize_env();
    unsafe {
        let empty = std::ffi::CString::new("").unwrap();
        libc::setlocale(libc::LC_ALL, empty.as_ptr());
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    process_root_flag("-R", &args);
    let amroot = unsafe { libc::getuid() } == 0;

    let mut parsed = parse_args(&args, amroot);

    // user: argv[optind] or self; extra operands ignored (no argc check)
    let (user, pw) = if let Some(u) = parsed.operands.first() {
        let name = u.to_string_lossy().into_owned();
        match xgetpwnam(&name) {
            Some(pw) => (name, pw),
            None => {
                eprintln!("{}: user '{}' does not exist", prog(), name);
                return ExitCode::from(E_NOPERM as u8);
            }
        }
    } else {
        match get_my_pwent() {
            Some(pw) => {
                let n = pw.name.clone();
                (n, pw)
            }
            None => {
                eprintln!("{}: Cannot determine your user name.", prog());
                return ExitCode::from(E_NOPERM as u8);
            }
        }
    };

    // check_perms: uid match only (no restricted-shell check for chfn)
    if !amroot && pw.uid != unsafe { libc::getuid() } {
        eprintln!("{}: Permission denied.", prog());
        return ExitCode::from(E_NOPERM as u8);
    }
    if let Err(code) = pam_check_perms("chfn", &prog()) {
        return ExitCode::from(code as u8);
    }

    get_old_fields(&mut parsed, &pw.gecos);

    if !(parsed.fflg || parsed.rflg || parsed.wflg || parsed.hflg || parsed.oflg) {
        println!("Changing the user information for {}", user);
        new_fields(&mut parsed, amroot);
    }

    check_fields_run(&parsed.fields);

    // rebuild GECOS; >80 chars of content -> "fields too long"
    let f = &parsed.fields;
    if f.fullnm.len() + f.roomno.len() + f.workph.len() + f.homeph.len() + f.slop.len() > 80 {
        eprintln!("{}: fields too long", prog());
        return ExitCode::from(E_NOPERM as u8);
    }
    // snprintf("%s,%s,%s,%s%s%s", fullnm, roomno, workph, homeph,
    //          slop?",":"", slop) — three literal commas only.
    let new_gecos = format!(
        "{},{},{},{}{}{}",
        f.fullnm,
        f.roomno,
        f.workph,
        f.homeph,
        if f.slop.is_empty() { "" } else { "," },
        f.slop
    );

    // update_gecos()
    unsafe {
        if libc::setuid(0) != 0 {
            eprintln!("Cannot change ID to root.");
            return ExitCode::from(E_NOPERM as u8);
        }
    }
    unsafe {
        libc::signal(libc::SIGALRM, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGTSTP, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::umask(0);
    }
    if pw_lock().is_err() {
        eprintln!("{}: cannot lock {}; try again later.", prog(), PASSWD_FILE);
        return ExitCode::from(E_NOPERM as u8);
    }
    let mut db = match PwDb::open_write() {
        Some(d) => d,
        None => {
            eprintln!("{}: cannot open {}", prog(), PASSWD_FILE);
            pw_unlock_quiet();
            return ExitCode::from(E_NOPERM as u8);
        }
    };
    if db.locate(&user).is_none() {
        eprintln!(
            "{}: user '{}' does not exist in {}",
            prog(),
            user,
            PASSWD_FILE
        );
        pw_unlock_quiet();
        return ExitCode::from(E_NOPERM as u8);
    }
    // pw_update with pw_gecos = new_gecos
    let mut newpw = db.locate(&user).unwrap();
    newpw.gecos = new_gecos;
    if db.replace_pw(&user, newpw).is_none() {
        eprintln!(
            "{}: failed to prepare the new {} entry '{}'",
            prog(),
            PASSWD_FILE,
            user
        );
        pw_unlock_quiet();
        return ExitCode::from(E_NOPERM as u8);
    }
    if !db.close() {
        eprintln!(
            "{}: failure while writing changes to {}",
            prog(),
            PASSWD_FILE
        );
        pw_unlock_quiet();
        return ExitCode::from(E_NOPERM as u8);
    }
    db.unlock();
    pw_unlock();
    ExitCode::SUCCESS
}
