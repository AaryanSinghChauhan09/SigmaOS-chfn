// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-chfn core library — faithful port of shadow(1) chfn:
//! env sanitization, -R/--root chroot handling, getpwnam/getpwuid lookup,
//! /etc/shells membership, PAM authentication, interactive shell prompt,
//! field validation, and the pwio /etc/passwd update machinery
//! (lock file protocol, backup, atomic rename).

use std::ffi::{CStr, CString, OsString};
use std::io::Write;

use std::path::Path;
use std::process::ExitCode;

pub const PASSWD_FILE: &str = "/etc/passwd";
pub const EXTRAUSERS_PASSWD_FILE: &str = "/var/lib/extrausers/passwd";

static USE_EXTRAUSERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// pw_setdbname(EXTRAUSERS_PASSWD_FILE) equivalent.
pub fn set_use_extrausers(v: bool) {
    USE_EXTRAUSERS.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Active passwd database path (pw_dbname).
pub fn passwd_file() -> &'static str {
    if USE_EXTRAUSERS.load(std::sync::atomic::Ordering::Relaxed) {
        EXTRAUSERS_PASSWD_FILE
    } else {
        PASSWD_FILE
    }
}
pub const LOGINDEFS_FILE: &str = "/etc/login.defs";

static PROG_NAME: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

/// log_set_progname(): shadow_progname used by library diagnostics.
pub fn set_prog_name(name: &str) {
    if let Ok(mut g) = PROG_NAME.write() {
        *g = name.to_string();
    }
}

fn prog_name() -> String {
    PROG_NAME
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "chfn".to_string())
}
pub const SHELLS_FILE: &str = "/etc/shells";
const E_BAD_ARG: i32 = 3;
const E_NOPERM: i32 = 1;

// ---------------------------------------------------------------------------
// Program identity / environment
// ---------------------------------------------------------------------------

/// Basename(): strip directory portion (and trailing slashes are kept
/// verbatim like shadow's implementation).
pub fn basename(path: &str) -> String {
    match path.rfind('/') {
        Some(i) if i > 0 => path[i + 1..].to_string(),
        Some(_) => path[1..].to_string(),
        None => path.to_string(),
    }
}

/// sanitize_env(): drop forbidden-prefixed variables and slash-bearing
/// LC_*/LANG*/LANGUAGE* entries from the process environment.
pub fn sanitize_env() {
    let forbid = [
        "_RLD_=",
        "BASH_ENV=",
        "ENV=",
        "IFS=",
        "KRB_CONF=",
        "LD_",
        "LIBPATH=",
        "MAIL=",
        "NLSPATH=",
        "PATH=",
        "SHELL=",
        "SHLIB_PATH=",
        "HOME=",
    ];
    let noslash = ["LANG=", "LANGUAGE=", "LC_"];
    let keys: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    for k in keys {
        let s = k.to_string_lossy();
        let kv = format!("{}=", s);
        if forbid.iter().any(|p| kv.starts_with(p)) {
            unsafe { libc::unsetenv(cstr(&kv).as_ptr()) };
            continue;
        }
        if noslash.iter().any(|p| kv.starts_with(p)) && s.contains('/') {
            unsafe { libc::unsetenv(cstr(&kv).as_ptr()) };
        }
    }
}

pub fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// passwd database access (NSS via libc)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Passwd {
    pub name: String,
    pub passwd: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
}

unsafe fn field_str(p: *const libc::c_char) -> String {
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

unsafe fn pw_dup(pw: *const libc::passwd) -> Option<Passwd> {
    if pw.is_null() {
        return None;
    }
    Some(Passwd {
        name: field_str((*pw).pw_name),
        passwd: field_str((*pw).pw_passwd),
        uid: (*pw).pw_uid,
        gid: (*pw).pw_gid,
        gecos: field_str((*pw).pw_gecos),
        dir: field_str((*pw).pw_dir),
        shell: field_str((*pw).pw_shell),
    })
}

/// xgetpwnam(): getpwnam_r loop, NULL on failure.
pub fn xgetpwnam(name: &str) -> Option<Passwd> {
    let c = cstr(name);
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            let rc = libc::getpwnam_r(
                c.as_ptr(),
                &mut pw,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() {
                return pw_dup(result);
            }
            return None;
        }
    }
}

/// xgetpwuid(): getpwuid_r loop, NULL on failure.
pub fn xgetpwuid(uid: u32) -> Option<Passwd> {
    unsafe {
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 1024];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            let rc = libc::getpwuid_r(
                uid,
                &mut pw,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            );
            if rc == libc::ERANGE {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() {
                return pw_dup(result);
            }
            return None;
        }
    }
}

/// getlogin(3): login name of the session leader, or NULL.
pub fn getlogin_name() -> Option<String> {
    unsafe {
        let p = libc::getlogin();
        if p.is_null() {
            None
        } else {
            let s = CStr::from_ptr(p).to_string_lossy().into_owned();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
    }
}

/// get_my_pwent(): getlogin() name whose uid matches ruid, else ruid.
pub fn get_my_pwent() -> Option<Passwd> {
    let ruid = unsafe { libc::getuid() };
    if let Some(name) = getlogin_name() {
        if let Some(pw) = xgetpwnam(&name) {
            if pw.uid == ruid {
                return Some(pw);
            }
        }
    }
    xgetpwuid(ruid)
}

// ---------------------------------------------------------------------------
// /etc/shells
// ---------------------------------------------------------------------------

mod shell_ffi {
    use std::ffi::c_char;
    unsafe extern "C" {
        pub fn setusershell();
        pub fn getusershell() -> *mut c_char;
        pub fn endusershell();
        pub fn lckpwdf() -> i32;
        pub fn ulckpwdf();
    }
}

/// shell_is_listed(): getusershell() membership in /etc/shells.
pub fn shell_is_listed(sh: &str) -> bool {
    unsafe {
        shell_ffi::setusershell();
        let mut found = false;
        loop {
            let p = shell_ffi::getusershell();
            if p.is_null() {
                break;
            }
            if CStr::from_ptr(p).to_bytes() == sh.as_bytes() {
                found = true;
                break;
            }
        }
        shell_ffi::endusershell();
        found
    }
}

/// is_restricted_shell(): shells not in /etc/shells are restricted.
pub fn is_restricted_shell(sh: &str) -> bool {
    !shell_is_listed(sh)
}

// ---------------------------------------------------------------------------
// field validation / interactive edit
// ---------------------------------------------------------------------------

/// valid_field(): -1 illegal chars, 1 non-printable, 0 ok.
pub fn valid_field(field: &str, illegal: &str) -> i32 {
    // C valid_field() scans bytes: strchr(illegal) per byte, then
    // !isprint() per byte — in the C locale only 0x20..=0x7e print,
    // so any byte >= 0x80 (e.g. UTF-8) yields err=1.
    for &b in field.as_bytes() {
        if illegal.as_bytes().contains(&b) {
            return -1;
        }
    }
    for &b in field.as_bytes() {
        if !(0x20..=0x7e).contains(&b) {
            return 1;
        }
    }
    0
}

/// change_field(): prompt "\tPROMPT [value]: ", read a line, trim and
/// copy into buf when non-empty. maxsize capped at 200 like the C code.
fn c_isspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// change_field() from lib/fields.c: prompt, fgets(newf,200), require a
/// newline, keep buf on empty line, clear buf on whitespace-only input,
/// trim isspace both ends, copy at most 199 bytes.
pub fn change_field(buf: &mut String, prompt: &str) {
    print!("\t{prompt} [{buf}]: ");
    let _ = std::io::stdout().flush();
    // fgets(newf, 200, stdin): at most 199 bytes; stops after '\n'.
    let mut newf: Vec<u8> = Vec::with_capacity(200);
    {
        use std::io::Read;
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        while newf.len() < 199 {
            let mut b = [0u8; 1];
            match lock.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    newf.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
            }
        }
    }
    // fgets() == NULL only when EOF/error before any byte.
    if newf.is_empty() {
        return;
    }
    // strchr(newf,'\n') == NULL -> return (no change; excess stays buffered)
    let Some(nl) = newf.iter().position(|&b| b == b'\n') else {
        return;
    };
    let mut s = &newf[..nl];
    // newf[0] == '\0' (bare newline) -> keep buf
    if s.is_empty() {
        return;
    }
    // trim trailing isspace, then leading isspace (C order)
    while let Some(&b) = s.last() {
        if c_isspace(b) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    let mut i = 0;
    while i < s.len() && c_isspace(s[i]) {
        i += 1;
    }
    s = &s[i..];
    // strncpy(buf, cp, 199); s <= 198 bytes here.
    *buf = String::from_utf8_lossy(s).into_owned();
}

// ---------------------------------------------------------------------------
// pwio: /etc/passwd update machinery (shadow commonio)
// ---------------------------------------------------------------------------

const PASSWD_ENTRY_MAX_LENGTH: usize = 2048; // generous upper bound

/// sgetpwent(): parse one /etc/passwd line into a Passwd. Returns None
/// for malformed lines (wrong field count, bad uid/gid).
pub fn sgetpwent(line: &str) -> Option<Passwd> {
    if line.len() >= PASSWD_ENTRY_MAX_LENGTH {
        eprintln!(
            "{}: Too long passwd entry encountered, file corruption?",
            prog_name()
        );
        return None;
    }
    let fields: Vec<&str> = line.split(':').collect();
    // C loop requires exactly NFIELDS (7) fields: 6 colons.
    if fields.len() != 7 || fields[2].is_empty() || fields[3].is_empty() {
        return None;
    }
    let uid = parse_uid(fields[2])?;
    let gid = parse_uid(fields[3])?;
    Some(Passwd {
        name: fields[0].to_string(),
        passwd: fields[1].to_string(),
        uid,
        gid,
        gecos: fields[4].to_string(),
        dir: fields[5].to_string(),
        shell: fields[6].to_string(),
    })
}

fn parse_uid(s: &str) -> Option<u32> {
    // get_uid(): strtoll base 10, whole string, in uid_t range.
    if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'+')
    {
        return None;
    }
    let v: i64 = s.parse().ok()?;
    if v < 0 || v > u32::MAX as i64 {
        return None;
    }
    Some(v as u32)
}

/// passwd_put(): glibc putpwent() format.
fn passwd_put(pw: &Passwd) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}:{}\n",
        pw.name, pw.passwd, pw.uid, pw.gid, pw.gecos, pw.dir, pw.shell
    )
}

fn passwd_valid(pw: &Passwd) -> bool {
    pw.uid != u32::MAX
        && valid_field(&pw.name, ":\n") != -1
        && valid_field(&pw.passwd, ":\n") != -1
        && valid_field(&pw.gecos, ":\n") != -1
        && valid_field(&pw.dir, ":\n") != -1
        && valid_field(&pw.shell, ":\n") != -1
        && pw.name.len() + pw.passwd.len() + pw.gecos.len() + pw.dir.len() + pw.shell.len() + 100
            <= PASSWD_ENTRY_MAX_LENGTH
}

#[derive(Clone)]
struct Entry {
    line: Option<String>, // raw line without '\n' (None for new entries)
    pw: Option<Passwd>,   // parsed entry (None for NIS/unparseable lines)
    changed: bool,
}

pub struct PwDb {
    entries: Vec<Entry>,
    changed: bool,
}

impl PwDb {
    /// commonio_open(O_CREAT|O_RDWR): parses every line; NIS (+/-) and
    /// unparseable lines keep raw text only. Err(()) on open failure.
    pub fn open_write() -> Option<PwDb> {
        let data = match std::fs::read(passwd_file()) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return None,
        };
        let mut entries = Vec::new();
        if data.is_empty() {
            return Some(PwDb {
                entries,
                changed: false,
            });
        }
        for raw in data.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw).into_owned();
            let nis = line.starts_with('+') || line.starts_with('-');
            let pw = if nis { None } else { sgetpwent(&line) };
            entries.push(Entry {
                line: Some(line),
                pw,
                changed: false,
            });
        }
        // split() on trailing '\n' yields a final empty piece — C fgets
        // never produces a phantom empty line.
        if data.last() == Some(&b'\n') {
            entries.pop();
        }
        Some(PwDb {
            entries,
            changed: false,
        })
    }

    /// pw_locate(): first entry whose parsed name matches.
    pub fn locate(&self, name: &str) -> Option<Passwd> {
        self.entries
            .iter()
            .find_map(|e| e.pw.as_ref().filter(|p| p.name == name).cloned())
    }

    /// Replace the located entry's passwd data (pw_update core).
    /// Prints the duplicate-entry diagnostic itself like commonio_update.
    pub fn replace(&mut self, user: &str, newshell: &str) -> Option<()> {
        let mut newpw = self.locate(user)?;
        newpw.shell = newshell.to_string();
        if !passwd_valid(&newpw) {
            return None;
        }
        // commonio_update(): duplicate names are an error (message to
        // stderr), then the caller reports the prepare failure.
        let matches = self
            .entries
            .iter()
            .filter(|e| e.pw.as_ref().is_some_and(|p| p.name == user))
            .count();
        if matches > 1 {
            eprintln!(
                "Multiple entries named '{}' in {}. Please fix this with pwck or grpck.",
                user,
                passwd_file()
            );
            return None;
        }
        for e in &mut self.entries {
            if let Some(p) = &e.pw {
                if p.name == user {
                    e.pw = Some(newpw);
                    e.changed = true;
                    self.changed = true;
                    return Some(());
                }
            }
        }
        // not found -> insert before first NIS entry (KEEP_NIS_AT_END)
        let pos = self
            .entries
            .iter()
            .position(|e| {
                e.line
                    .as_deref()
                    .is_some_and(|l| l.starts_with('+') || l.starts_with('-'))
            })
            .unwrap_or(self.entries.len());
        self.entries.insert(
            pos,
            Entry {
                line: None,
                pw: Some(newpw),
                changed: true,
            },
        );
        self.changed = true;
        Some(())
    }

    /// pw_update() with an arbitrary replacement entry (chfn gecos path).
    pub fn replace_pw(&mut self, user: &str, newpw: Passwd) -> Option<()> {
        if !passwd_valid(&newpw) {
            return None;
        }
        let matches = self
            .entries
            .iter()
            .filter(|e| e.pw.as_ref().is_some_and(|p| p.name == user))
            .count();
        if matches > 1 {
            eprintln!(
                "Multiple entries named '{}' in {}. Please fix this with pwck or grpck.",
                user,
                passwd_file()
            );
            return None;
        }
        for e in &mut self.entries {
            if let Some(p) = &e.pw {
                if p.name == user {
                    e.pw = Some(newpw);
                    e.changed = true;
                    self.changed = true;
                    return Some(());
                }
            }
        }
        let pos = self
            .entries
            .iter()
            .position(|e| {
                e.line
                    .as_deref()
                    .is_some_and(|l| l.starts_with('+') || l.starts_with('-'))
            })
            .unwrap_or(self.entries.len());
        self.entries.insert(
            pos,
            Entry {
                line: None,
                pw: Some(newpw),
                changed: true,
            },
        );
        self.changed = true;
        Some(())
    }

    /// commonio_close(): if changed, write backup + new file + rename.
    /// Returns false on any write/rename failure.
    pub fn close(&mut self) -> bool {
        if !self.changed {
            return true;
        }
        // Backup: copy of the ORIGINAL file (we never modified it).
        let pf = passwd_file();
        let backup = format!("{pf}-");
        if let Ok(data) = std::fs::read(pf) {
            let _ = std::fs::write(&backup, &data);
        }
        // Write new file to passwd+ then rename.
        let tmp = format!("{pf}+");
        let mut out = Vec::new();
        for e in &self.entries {
            if e.changed {
                if let Some(p) = &e.pw {
                    out.extend_from_slice(passwd_put(p).as_bytes());
                    continue;
                }
            }
            if let Some(l) = &e.line {
                out.extend_from_slice(l.as_bytes());
                out.push(b'\n');
            }
        }
        std::fs::write(&tmp, &out).is_ok() && {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
            }
            lrename(&tmp, pf).is_ok()
        }
    }

    pub fn unlock(&self) {
        let lock = format!("{}.lock", passwd_file());
        let _ = std::fs::remove_file(lock);
    }

    pub fn is_changed(&self) -> bool {
        self.changed
    }
}

fn err_text(e: &std::io::Error) -> String {
    // strerror() text without the Rust "(os error N)" suffix.
    let msg = e.to_string();
    msg.split(" (os error").next().unwrap_or(&msg).to_string()
}

/// lrename(): rename old->new; if new is a symlink, rename onto its
/// resolved target instead.
fn lrename(old: &str, new: &str) -> std::io::Result<()> {
    let target = Path::new(new);
    let dest = if target
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        std::fs::canonicalize(target).unwrap_or_else(|_| Path::new(new).to_path_buf())
    } else {
        Path::new(new).to_path_buf()
    };
    std::fs::rename(old, dest)
}

// ---------------------------------------------------------------------------
// pw_lock protocol (commonio_lock / do_lock_file)
// ---------------------------------------------------------------------------

/// Acquire the passwd lock. Uses lckpwdf() when available, then the
/// /etc/passwd.<pid> -> /etc/passwd.lock hardlink protocol with up to
/// 15 retries (1s apart). Returns Err on failure.
pub fn pw_lock() -> Result<(), String> {
    // lckpwdf() path: only on first lock.
    let lck_failed = unsafe { shell_ffi::lckpwdf() } == -1;
    if lck_failed {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("{}: Permission denied.", prog_name());
        }
        return Err("lckpwdf".to_string());
    }
    let pf = passwd_file();
    let file = format!("{pf}.{}", std::process::id());
    let lock = format!("{pf}.lock");
    for i in 0..15 {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        if do_lock_file(&file, &lock, i == 14)? {
            return Ok(());
        }
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("{}: Permission denied.", prog_name());
            return Err("lock".to_string());
        }
    }
    Err("lock".to_string())
}

/// do_lock_file(): create `file` containing the pid, hardlink to `lock`.
/// On contention, steal the lock if the recorded pid is dead.
fn do_lock_file(file: &str, lock: &str, log: bool) -> Result<bool, String> {
    let pid = std::process::id().to_string();
    if let Err(e) = std::fs::write(file, format!("{pid}\n")) {
        if log {
            eprintln!("{}: {file}: {}", prog_name(), err_text(&e));
        }
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::hard_link(file, lock).is_ok() {
        // check_link_count: the file must have nlink==2.
        let ok = std::fs::metadata(file)
            .map(|m| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    m.nlink() == 2
                }
                #[cfg(not(unix))]
                {
                    true
                }
            })
            .unwrap_or(false);
        let _ = std::fs::remove_file(file);
        if !ok && log {
            eprintln!(
                "{}: {file}: lock file already used (nlink: != 2)",
                prog_name()
            );
        }
        return Ok(ok);
    }
    // Lock exists: read pid, steal if dead.
    let content = match std::fs::read_to_string(lock) {
        Ok(c) => c,
        Err(e) => {
            if log {
                eprintln!("{}: {lock}: {}", prog_name(), err_text(&e));
            }
            let _ = std::fs::remove_file(file);
            return Ok(false);
        }
    };
    if content.trim().is_empty() {
        if log {
            eprintln!("{}: existing lock file {lock} without a PID", prog_name());
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    let pid: i64 = match content.trim().parse() {
        Ok(p) => p,
        Err(_) => {
            if log {
                eprintln!(
                    "{}: existing lock file {lock} with an invalid PID '{}'",
                    prog_name(),
                    content.trim()
                );
            }
            let _ = std::fs::remove_file(file);
            return Ok(false);
        }
    };
    let alive = unsafe { libc::kill(pid as i32, 0) == 0 };
    if alive {
        if log {
            eprintln!("{}: lock {lock} already used by PID {pid}", prog_name());
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    if std::fs::remove_file(lock).is_err() {
        if log {
            eprintln!("{}: cannot get lock {lock}", prog_name());
        }
        let _ = std::fs::remove_file(file);
        return Ok(false);
    }
    match std::fs::hard_link(file, lock) {
        Ok(()) => {
            let _ = std::fs::remove_file(file);
            Ok(true)
        }
        Err(e) => {
            if log {
                eprintln!("{}: cannot get lock {lock}: {}", prog_name(), err_text(&e));
            }
            let _ = std::fs::remove_file(file);
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------
// PAM authentication (check_perms USE_PAM path)
// ---------------------------------------------------------------------------

mod pam_ffi {
    use std::ffi::{c_char, c_int, c_void};

    #[repr(C)]
    pub struct PamMessage {
        pub msg_style: c_int,
        pub msg: *const c_char,
    }

    #[repr(C)]
    pub struct PamResponse {
        pub resp: *mut c_char,
        pub resp_retcode: c_int,
    }

    #[repr(C)]
    pub struct PamConv {
        pub conv: unsafe extern "C" fn(
            c_int,
            *const *const PamMessage,
            *mut *mut PamResponse,
            *mut c_void,
        ) -> c_int,
        pub appdata_ptr: *mut c_void,
    }

    pub type PamHandle = c_void;

    unsafe extern "C" {
        pub fn pam_start(
            service_name: *const c_char,
            user: *const c_char,
            conv: *const PamConv,
            handle: *mut *mut PamHandle,
        ) -> c_int;
        pub fn pam_authenticate(handle: *mut PamHandle, flags: c_int) -> c_int;
        pub fn pam_acct_mgmt(handle: *mut PamHandle, flags: c_int) -> c_int;
        pub fn pam_end(handle: *mut PamHandle, status: c_int) -> c_int;
        pub fn pam_strerror(handle: *mut PamHandle, errnum: c_int) -> *const c_char;
        pub fn misc_conv(
            num_msg: c_int,
            msg: *const *const PamMessage,
            resp: *mut *mut PamResponse,
            appdata_ptr: *mut c_void,
        ) -> c_int;
    }
}

/// check_perms() PAM block: authenticate the CALLING user via the
/// "chsh" PAM service, then account management.
pub fn pam_check_perms(service: &str, prog: &str) -> Result<(), i32> {
    use pam_ffi::*;
    let pampw = match get_my_pwent() {
        Some(p) => p,
        None => {
            eprintln!("{prog}: Cannot determine your user name.");
            return Err(E_NOPERM);
        }
    };
    let service = cstr(service);
    let user = cstr(&pampw.name);
    let conv = PamConv {
        conv: misc_conv,
        appdata_ptr: std::ptr::null_mut(),
    };
    let mut pamh: *mut PamHandle = std::ptr::null_mut();
    let mut retval = unsafe { pam_start(service.as_ptr(), user.as_ptr(), &conv, &mut pamh) };
    if retval == 0 {
        retval = unsafe { pam_authenticate(pamh, 0) };
    }
    if retval == 0 {
        retval = unsafe { pam_acct_mgmt(pamh, 0) };
    }
    if retval != 0 {
        let msg = unsafe {
            if pamh.is_null() {
                "PAM error".to_string()
            } else {
                let p = pam_strerror(pamh, retval);
                if p.is_null() {
                    "PAM error".to_string()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            }
        };
        eprintln!("{prog}: PAM: {}", msg);
        unsafe {
            if !pamh.is_null() {
                pam_end(pamh, retval);
            }
        }
        return Err(E_NOPERM);
    }
    unsafe {
        pam_end(pamh, retval);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// root flag / chroot
// ---------------------------------------------------------------------------

/// process_root_flag("-R", argc, argv): scan raw argv for -R/--root.
/// Exits with E_BAD_ARG on errors; chroots when a path is given.
pub fn process_root_flag(short_opt: &str, args: &[OsString]) -> Option<String> {
    let mut newroot: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].to_string_lossy().into_owned();
        let mut val: Option<String> = None;
        let matched = if a == "--root" || a == short_opt {
            true
        } else if let Some(rest) = a.strip_prefix("--root=") {
            val = Some(rest.to_string());
            true
        } else {
            false
        };
        if matched {
            if newroot.is_some() {
                eprintln!("{}: multiple --root options", prog_name());
                std::process::exit(E_BAD_ARG);
            }
            if let Some(v) = val {
                newroot = Some(v);
            } else if i + 1 == args.len() {
                eprintln!("{}: option '{a}' requires an argument", prog_name());
                std::process::exit(E_BAD_ARG);
            } else {
                i += 1;
                newroot = Some(args[i].to_string_lossy().into_owned());
            }
        }
        i += 1;
    }
    if let Some(root) = newroot {
        change_root(&root);
    }
    None
}

fn change_root(newroot: &str) {
    unsafe {
        let gid = libc::getgid();
        let uid = libc::getuid();
        if libc::setregid(gid, gid) != 0 || libc::setreuid(uid, uid) != 0 {
            let e = std::io::Error::last_os_error();
            eprintln!(
                "{}: failed to drop privileges ({})",
                prog_name(),
                err_text(&e)
            );
            std::process::exit(1);
        }
    }
    if !newroot.starts_with('/') {
        eprintln!(
            "{}: invalid chroot path '{}', only absolute paths are supported.",
            prog_name(),
            newroot
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::access(cstr(newroot).as_ptr(), libc::F_OK) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "{}: cannot access chroot directory {}: {}",
            prog_name(),
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::chdir(cstr(newroot).as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "{}: cannot chdir to chroot directory {}: {}",
            prog_name(),
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
    if unsafe { libc::chroot(cstr(newroot).as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        eprintln!(
            "{}: unable to chroot to directory {}: {}",
            prog_name(),
            newroot,
            err_text(&e)
        );
        std::process::exit(E_BAD_ARG);
    }
}

// ---------------------------------------------------------------------------
// helpers used by main.rs
// ---------------------------------------------------------------------------

pub fn exit_with(code: i32) -> ExitCode {
    ExitCode::from(code as u8)
}

/// pw_unlock(): remove the lock file and release lckpwdf().
pub fn pw_unlock() {
    unsafe {
        shell_ffi::ulckpwdf();
    }
    let _ = std::fs::remove_file(format!("{}.lock", passwd_file()));
}

// ---------------------------------------------------------------------------
// login.defs (getdef_str)
// ---------------------------------------------------------------------------

/// def_table names in the Debian noble shadow(1) 4.13+dfsg1 build
/// (verified against the shipped binary's table): these accept values
/// from login.defs and are returned by getdef_*.
const DEF_TABLE: &[&str] = &[
    "CHFN_RESTRICT",
    "CONSOLE_GROUPS",
    "CONSOLE",
    "CREATE_HOME",
    "DEFAULT_HOME",
    "ENCRYPT_METHOD",
    "ENV_PATH",
    "ENV_SUPATH",
    "ERASECHAR",
    "FAILLOG_ENAB",
    "FAKE_SHELL",
    "FTMP_FILE",
    "GID_MAX",
    "GID_MIN",
    "HOME_MODE",
    "HUSHLOGIN_FILE",
    "KILLCHAR",
    "LASTLOG_UID_MAX",
    "LOGIN_RETRIES",
    "LOGIN_TIMEOUT",
    "LOG_OK_LOGINS",
    "LOG_UNKFAIL_ENAB",
    "MAIL_DIR",
    "MAIL_FILE",
    "MAX_MEMBERS_PER_GROUP",
    "MD5_CRYPT_ENAB",
    "NONEXISTENT",
    "PASS_MAX_DAYS",
    "PASS_MIN_DAYS",
    "PASS_WARN_AGE",
    "SHA_CRYPT_MAX_ROUNDS",
    "SHA_CRYPT_MIN_ROUNDS",
    "YESCRYPT_COST_FACTOR",
    "SUB_GID_COUNT",
    "SUB_GID_MAX",
    "SUB_GID_MIN",
    "SUB_UID_COUNT",
    "SUB_UID_MAX",
    "SUB_UID_MIN",
    "SULOG_FILE",
    "SU_NAME",
    "SYS_GID_MAX",
    "SYS_GID_MIN",
    "SYS_UID_MAX",
    "SYS_UID_MIN",
    "TTYGROUP",
    "TTYPERM",
    "TTYTYPE_FILE",
    "UID_MAX",
    "UID_MIN",
    "UMASK",
    "USERDEL_CMD",
    "USERGROUPS_ENAB",
    "SYSLOG_SG_ENAB",
    "SYSLOG_SU_ENAB",
    "FORCE_SHADOW",
    "GRANT_AUX_GROUP_SUBIDS",
    "PREVENT_NO_AUTH",
];

/// knowndef_table names (PAMDEFS + FOREIGNDEFS): recognised so no warning
/// is emitted, but def_find returns NULL — getdef_* never yields a value.
const KNOWDEF_TABLE: &[&str] = &[
    "CHFN_AUTH",
    "CHSH_AUTH",
    "CRACKLIB_DICTPATH",
    "ENV_HZ",
    "ENVIRON_FILE",
    "ENV_TZ",
    "FAILLOG_ENAB",
    "HMAC_CRYPTO_ALGO",
    "ISSUE_FILE",
    "LASTLOG_ENAB",
    "LOGIN_STRING",
    "MAIL_CHECK_ENAB",
    "MOTD_FILE",
    "NOLOGINS_FILE",
    "OBSCURE_CHECKS_ENAB",
    "PASS_ALWAYS_WARN",
    "PASS_CHANGE_TRIES",
    "PASS_MAX_LEN",
    "PASS_MIN_LEN",
    "PORTTIME_CHECKS_ENAB",
    "QUOTAS_ENAB",
    "SU_WHEEL_ONLY",
    "ULIMIT",
    "ALWAYS_SET_PATH",
    "ENV_ROOTPATH",
    "LOGIN_KEEP_USERNAME",
    "LOGIN_PLAIN_PROMPT",
    "MOTD_FIRSTONLY",
];

fn login_defs() -> &'static std::collections::HashMap<String, String> {
    static DEFS: std::sync::OnceLock<std::collections::HashMap<String, String>> =
        std::sync::OnceLock::new();
    DEFS.get_or_init(|| {
        let mut table: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let Ok(data) = std::fs::read_to_string(LOGINDEFS_FILE) else {
            return table;
        };
        for raw in data.lines() {
            // trim trailing isspace
            let line = raw.trim_end();
            // name = first non-ws token; skip comments/empty/single-field
            let trimmed = line.trim_start_matches([' ', '\t']);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(sep) = trimmed.find([' ', '\t']) else {
                continue;
            };
            let name = &trimmed[..sep];
            let mut value = trimmed[sep + 1..]
                .trim_start_matches([' ', '\t', '"'])
                .to_string();
            if let Some(q) = value.find('"') {
                value.truncate(q);
            }
            if DEF_TABLE.contains(&name) {
                // putdef_str: last occurrence wins (single def slot).
                table.insert(name.to_string(), value);
            } else if !KNOWDEF_TABLE.contains(&name) {
                eprintln!(
                    "configuration error - unknown item '{}' (notify administrator)",
                    name
                );
            }
        }
        table
    })
}

/// getdef_str(): value for `item` from def_table, else NULL. Names in
/// knowndef_table return NULL silently; names in neither warn once at
/// load time only for file entries (a queried unknown name also warns,
/// matching def_find).
pub fn getdef_str(item: &str) -> Option<String> {
    let _ = login_defs();
    if DEF_TABLE.contains(&item) {
        return login_defs().get(item).cloned();
    }
    if !KNOWDEF_TABLE.contains(&item) {
        eprintln!(
            "configuration error - unknown item '{}' (notify administrator)",
            item
        );
    }
    None
}

// ---------------------------------------------------------------------------
// GECOS field machinery
// ---------------------------------------------------------------------------

/// copy_field(): extract the next non-'=' GECOS field into `out`;
/// '='-containing fields are appended to `extra` (comma-separated).
/// Returns the remaining input after the field's comma (None at end).
pub fn copy_field(
    input: &mut Option<String>,
    mut out: Option<&mut String>,
    extra: &mut String,
) -> Option<String> {
    loop {
        let cur = input.take()?;
        // split at first ','
        let (field, after) = match cur.find(',') {
            Some(i) => (cur[..i].to_string(), Some(cur[i + 1..].to_string())),
            None => (cur, None),
        };
        if !field.contains('=') {
            if let Some(o) = out.take() {
                *o = field;
            }
            return after;
        }
        // '=' field -> extra
        if !extra.is_empty() {
            extra.push(',');
        }
        extra.push_str(&field);
        let next = after?;
        *input = Some(next);
    }
}
