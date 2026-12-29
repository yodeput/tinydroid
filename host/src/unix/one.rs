//! The claim of the device (crate::one) on Linux, patched for a container: two locks on a fixed lock file instead of /dev/full, whose host node a container does not have.
//! The single-instance rule is unchanged: flock + fcntl exclusive locks on one fixed path, held for the life of the process, released by the kernel however it ends.
//! Scope is this container/VM only, which is the whole machine for this personal test install.
use super::sock;
use crate::one::Claim;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::*;
use std::sync::Mutex;

/// The same for ever: a version that looks elsewhere would run beside this one
const NODE: &str = "/tmp/tinydroid-one.lock";
/// It stays open for as long as this process is the device. (More than once if somebody has put another one in its place)
static HELD: Mutex<Vec<i32>> = Mutex::new(Vec::new());
fn last() -> i32 { std::io::Error::last_os_error().raw_os_error().unwrap_or(5) }
/// Where the system shows an open file of this process
fn at(s: i32) -> String { format!("/proc/self/fd/{s}") }
/// Which node is that? None: another device, or no device
fn which(p: &str) -> Option<(u64, u64)> { let m = std::fs::metadata(p).ok()?; let node = std::fs::metadata(NODE).ok()?; (m.is_file() && m.dev() == node.dev() && m.ino() == node.ino()).then(|| (m.dev(), m.ino())) }
fn open() -> i32 { unsafe { libc::open(c"/tmp/tinydroid-one.lock".as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC, 0o600) } }
fn whole() -> libc::flock { libc::flock { l_type: libc::F_WRLCK as _, l_whence: libc::SEEK_SET as _, l_start: 0, l_len: 0, l_pid: 0 } }
/// Get both locks. Whoever has them already gets them again. 0, or why not; EAGAIN: somebody else has one of them
fn lock(s: i32) -> i32 { if unsafe { libc::flock(s, libc::LOCK_EX | libc::LOCK_NB) == 0 && libc::fcntl(s, libc::F_SETLK, &whole()) == 0 } { 0 } else { last() } }
pub fn claim() -> Claim {
    let me = std::process::id() as i32;
    let mut held = HELD.lock().unwrap();
    // If this process has replaced itself, it has them already. What somebody else has passed on is not marked with its number, and stays as it is
    *held = std::fs::read_dir("/proc/self/fd").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).filter(|s| which(&at(*s)).is_some() && unsafe { libc::fcntl(*s, libc::F_GETOWN) } == me).collect();
    let (heir, here) = (!held.is_empty(), which(NODE));
    for s in held.iter() { sock::alone(*s); if lock(*s) == libc::EAGAIN { return Claim::Taken; } }
    if !held.iter().any(|s| which(&at(*s)) == here) {
        let s = open();
        let e = if s < 0 { last() } else { lock(s) };
        if e != 0 { if s >= 0 { sock::close(s); } return if e == libc::EAGAIN { Claim::Taken } else { Claim::Unknown(format!("{NODE}: {}. {HOW}", std::io::Error::from_raw_os_error(e))) }; }
        unsafe { libc::fcntl(s, libc::F_SETOWN, me); }
        held.push(s);
    }
    if heir { Claim::Heir } else { Claim::New }
}
const HOW: &str = "The lock file could not be opened or locked.";
/// This process is about to replace itself, and keeps them.
pub fn keep() { for s in HELD.lock().unwrap().iter() { if which(&at(*s)).is_some() { super::inherit(*s); } } }
/// Is it still there, or here again? It can go away by mistake once, not twice.
pub fn look() -> bool {
    static LOST: AtomicBool = AtomicBool::new(false);
    let here = which(NODE);
    let mine: Vec<i32> = HELD.lock().unwrap().iter().copied().filter(|s| which(&at(*s)).is_some()).collect();
    let there = !mine.is_empty() && mine.iter().all(|s| lock(*s) != libc::EAGAIN) && (here.is_none() || mine.iter().any(|s| which(&at(*s)) == here));
    there || !LOST.swap(true, Ordering::Relaxed) && matches!(claim(), Claim::New | Claim::Heir)
}
/// The process that has it, if one can see it from here. (Not for the device itself: it would lose a lock by closing the node)
pub fn whose() -> Option<i32> {
    let (s, mut l) = (open(), whole());
    if s < 0 { return None; }
    let r = unsafe { libc::fcntl(s, libc::F_GETLK, &mut l) };
    sock::close(s);
    (r == 0 && l.l_type != libc::F_UNLCK as i16 && l.l_pid > 0).then_some(l.l_pid)
}
/// Has the device started this process, with this same program? Or has a program of an app that it has started: those may start others, too, and all of them up to the device are this
/// same program.
pub fn child() -> bool {
    let file = |p: &str| std::fs::metadata(format!("/proc/{p}/exe")).map(|m| (m.dev(), m.ino())).ok();
    // (behind its name, in which anything may stand)
    let parent = |p: i32| std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?.rsplit_once(") ")?.1.split(' ').nth(1)?.parse::<i32>().ok();
    let Some(me) = file("self") else { return false };
    let up: Vec<i32> = std::iter::successors(Some(std::os::unix::process::parent_id() as i32), |p| parent(*p)).take_while(|p| file(&p.to_string()) == Some(me)).collect();
    !up.is_empty() && whose().is_some_and(|p| up.contains(&p))
}

