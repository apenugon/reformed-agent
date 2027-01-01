// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use super::{
    apply_termios, get_errno, handler_addr, present_action, query_action, restore_signals,
    restore_termios_on_signal, retry_eintr, set_errno, try_acquire_reader, HiddenTyping, ACTIVE,
    ARMING, DISARMING, IDLE, SAVED_FD, STATE, STATE_MASK,
};

const _: () = assert!(
    STATE_MASK != 0
        && IDLE == 0
        && ARMING != 0
        && ACTIVE != 0
        && DISARMING != 0
        && ARMING != ACTIVE
        && ARMING != DISARMING
        && ACTIVE != DISARMING
        && (ARMING & STATE_MASK) == ARMING
        && (ACTIVE & STATE_MASK) == ACTIVE
        && (DISARMING & STATE_MASK) == DISARMING
);

const CHILD_ENV: &str = "REFORMED_SECRET_ECHO_CHILD";
const READY_LINE: &str = "READY_SECRET_ECHO";
const SENTINEL_ERRNO: libc::c_int = libc::EIO;

static TEST_LOCK: Mutex<()> = Mutex::new(());
static CUSTOM_HITS: AtomicUsize = AtomicUsize::new(0);
static OTHER_HITS: AtomicUsize = AtomicUsize::new(0);
static HANDLER_ERRNO: AtomicUsize = AtomicUsize::new(0);

extern "C" fn record_signal(_signal: libc::c_int) {
    HANDLER_ERRNO.store(get_errno() as usize, Ordering::SeqCst);
    CUSTOM_HITS.fetch_add(1, Ordering::SeqCst);
}

extern "C" fn other_handler(_signal: libc::c_int) {
    OTHER_HITS.fetch_add(1, Ordering::SeqCst);
}

struct PtyPair {
    master: OwnedFd,
    slave: OwnedFd,
}

struct ActionGuard {
    signal: libc::c_int,
    previous: libc::sigaction,
}

impl ActionGuard {
    fn install(signal: libc::c_int, handler: libc::sighandler_t) -> Self {
        let previous = query_action(signal).expect("query previous sigaction");
        // SAFETY: An all-zero `sigaction` is valid before setting `sa_sigaction` and `sa_mask`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut action: libc::sigaction = unsafe { mem::zeroed() };
        // SAFETY: `sa_mask` is initialised with `sigemptyset`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }
        action.sa_sigaction = handler;
        // SAFETY: `handler` is async-signal-safe or `SIG_IGN`/`SIG_DFL`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(
            unsafe { libc::sigaction(signal, &action, ptr::null_mut()) },
            0,
            "install test sigaction failed"
        );
        Self { signal, previous }
    }
}

impl Drop for ActionGuard {
    fn drop(&mut self) {
        // SAFETY: `self.previous` was returned by `sigaction`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::sigaction(self.signal, &self.previous, ptr::null_mut());
        }
    }
}

fn open_pty() -> PtyPair {
    let mut master_raw: RawFd = -1;
    let mut slave_raw: RawFd = -1;
    // SAFETY: `master_raw` and `slave_raw` are writable; return value is
    // asserted zero before wrapping both descriptors in `OwnedFd`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        assert_eq!(
            libc::openpty(
                &mut master_raw,
                &mut slave_raw,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            ),
            0,
            "openpty failed"
        );
        PtyPair {
            master: OwnedFd::from_raw_fd(master_raw),
            slave: OwnedFd::from_raw_fd(slave_raw),
        }
    }
}

fn get_termios(fd: RawFd) -> libc::termios {
    let mut termios = mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `termios` is writable; return value is asserted zero before `assume_init`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        assert_eq!(
            libc::tcgetattr(fd, termios.as_mut_ptr()),
            0,
            "tcgetattr failed"
        );
        termios.assume_init()
    }
}

fn set_echo_on(fd: RawFd) {
    let mut termios = get_termios(fd);
    termios.c_lflag |= libc::ECHO;
    assert!(apply_termios(fd, &termios), "tcsetattr ECHO on failed");
}

fn spawn_child_waiting_on_pty(slave: &OwnedFd) -> (Child, BufReader<ChildStdout>) {
    let exe = std::env::current_exe().expect("current_exe");
    let child_slave = slave.try_clone().expect("clone PTY slave");
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "--nocapture",
            "secret_input::unix::tests::child_hide_and_wait",
        ])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::from(File::from(child_slave)))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));
    let mut line = String::new();
    let mut saw_ready = false;
    while stdout.read_line(&mut line).expect("read child stdout") > 0 {
        if line.trim() == READY_LINE {
            saw_ready = true;
            break;
        }
        line.clear();
    }
    assert!(saw_ready, "child must signal ready");
    (child, stdout)
}

fn assert_signal_restores_echo(signal: libc::c_int) {
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let before = get_termios(slave_fd);
    assert_ne!(
        before.c_lflag & libc::ECHO,
        0,
        "PTY must start with ECHO on"
    );

    let (mut child, _stdout) = spawn_child_waiting_on_pty(&pty.slave);
    let during = get_termios(slave_fd);
    assert_eq!(during.c_lflag & libc::ECHO, 0, "ECHO must be hidden");
    assert_eq!(
        during.c_cc[libc::VSUSP],
        libc::_POSIX_VDISABLE,
        "VSUSP must be disabled"
    );

    let pid = child.id() as libc::pid_t;
    // SAFETY: `pid` is the live child we spawned.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0, "kill child failed");
    let status = child.wait().expect("wait child");
    assert_eq!(
        status.signal(),
        Some(signal),
        "child must terminate with signal {signal}, got {status:?}"
    );

    let after = get_termios(slave_fd);
    assert_ne!(
        after.c_lflag & libc::ECHO,
        0,
        "ECHO must be restored after signal {signal}"
    );
    assert_eq!(
        after.c_cc[libc::VSUSP],
        before.c_cc[libc::VSUSP],
        "VSUSP must be restored after signal {signal}"
    );
}

#[test]
fn child_hide_and_wait() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    assert_eq!(
        SAVED_FD.load(Ordering::Relaxed),
        -1,
        "SAVED_FD must start unset"
    );
    let _guard = HiddenTyping::start().expect("PTY stdin must start HiddenTyping");
    println!("{READY_LINE}");
    let _ = std::io::stdout().flush();
    let mut buf = [0u8; 1];
    let _ = std::io::stdin().read(&mut buf);
}

#[test]
fn sigint_restores_pty_echo() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    assert_signal_restores_echo(libc::SIGINT);
}

#[test]
fn sigterm_restores_pty_echo() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    assert_signal_restores_echo(libc::SIGTERM);
}

#[test]
fn normal_child_return_restores_pty_echo() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let before = get_termios(slave_fd);

    let (mut child, _stdout) = spawn_child_waiting_on_pty(&pty.slave);
    assert_eq!(
        get_termios(slave_fd).c_lflag & libc::ECHO,
        0,
        "ECHO must be hidden before child unblocks"
    );
    let mut master = File::from(pty.master);
    master
        .write_all(b"\n")
        .expect("write unblock byte to PTY master");
    let status = child.wait().expect("wait child");
    assert!(status.success(), "child must exit 0, got {status:?}");

    let after = get_termios(slave_fd);
    assert_ne!(
        after.c_lflag & libc::ECHO,
        0,
        "ECHO must be restored on return"
    );
    assert_eq!(after.c_cc[libc::VSUSP], before.c_cc[libc::VSUSP]);
}

#[test]
fn drop_restores_termios_and_previous_handlers() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let before = get_termios(slave_fd);
    let prev_int = present_action(libc::SIGINT);
    let prev_term = present_action(libc::SIGTERM);

    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");
    assert_eq!(STATE.load(Ordering::Acquire), ACTIVE);
    assert_eq!(present_action(libc::SIGINT), Some(handler_addr()));
    assert_eq!(present_action(libc::SIGTERM), Some(handler_addr()));
    assert_eq!(get_termios(slave_fd).c_lflag & libc::ECHO, 0);

    drop(guard);
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
    assert_eq!(present_action(libc::SIGINT), prev_int);
    assert_eq!(present_action(libc::SIGTERM), prev_term);
    let after = get_termios(slave_fd);
    assert_ne!(
        after.c_lflag & libc::ECHO,
        0,
        "ECHO must be restored on drop"
    );
    assert_eq!(after.c_cc[libc::VSUSP], before.c_cc[libc::VSUSP]);
}

fn assert_state_active() {
    let state = STATE.load(Ordering::Acquire);
    // Reset before asserting so unwinding `guard` cannot spin if a mutant corrupts `STATE`.
    STATE.store(ACTIVE, Ordering::Release);
    assert_eq!(state, ACTIVE, "expected ACTIVE after handler");
}

#[test]
fn signal_restores_termios_errno_and_previous_handler() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let _prev_int = ActionGuard::install(
        libc::SIGINT,
        record_signal as *const () as libc::sighandler_t,
    );
    CUSTOM_HITS.store(0, Ordering::SeqCst);
    HANDLER_ERRNO.store(0, Ordering::SeqCst);

    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let before = get_termios(slave_fd);
    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");

    set_errno(SENTINEL_ERRNO);
    // SAFETY: Raises `SIGINT`, which restores termios, `errno` and the custom handler.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(
        unsafe { libc::raise(libc::SIGINT) },
        0,
        "raise SIGINT failed"
    );
    assert_state_active();
    assert_eq!(get_errno(), SENTINEL_ERRNO, "errno must be preserved");
    assert_eq!(
        HANDLER_ERRNO.load(Ordering::SeqCst),
        SENTINEL_ERRNO as usize,
        "previous handler must observe preserved errno"
    );
    assert_eq!(
        CUSTOM_HITS.load(Ordering::SeqCst),
        1,
        "previous handler must run"
    );
    assert_eq!(
        present_action(libc::SIGINT),
        Some(record_signal as *const () as libc::sighandler_t),
        "previous handler must stay restored"
    );
    let after = get_termios(slave_fd);
    assert_ne!(after.c_lflag & libc::ECHO, 0, "ECHO must be restored");
    assert_eq!(after.c_cc[libc::VSUSP], before.c_cc[libc::VSUSP]);
    drop(guard);
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn concurrent_drop_restoration_still_reraises_previous_handler() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let _prev_int = ActionGuard::install(
        libc::SIGINT,
        record_signal as *const () as libc::sighandler_t,
    );
    CUSTOM_HITS.store(0, Ordering::SeqCst);

    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");

    // Simulate `Drop` having restored the previous disposition before handler checks.
    assert!(!restore_signals(None), "Drop path must not request reraise");
    assert_eq!(
        present_action(libc::SIGINT),
        Some(record_signal as *const () as libc::sighandler_t)
    );
    restore_termios_on_signal(libc::SIGINT);
    assert_state_active();
    assert_eq!(
        CUSTOM_HITS.load(Ordering::SeqCst),
        1,
        "handler must still reraise when Drop restored the previous handler"
    );
    assert_ne!(
        get_termios(slave_fd).c_lflag & libc::ECHO,
        0,
        "ECHO must still be restored"
    );
    drop(guard);
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn sig_ign_is_preserved_without_installing_handler() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let _prev_int = ActionGuard::install(libc::SIGINT, libc::SIG_IGN);
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);

    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");
    assert_eq!(present_action(libc::SIGINT), Some(libc::SIG_IGN));
    assert_eq!(present_action(libc::SIGTERM), Some(handler_addr()));
    drop(guard);
    assert_eq!(present_action(libc::SIGINT), Some(libc::SIG_IGN));
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn replaced_handler_is_not_overwritten_or_reraised() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    OTHER_HITS.store(0, Ordering::SeqCst);
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let prev_int = query_action(libc::SIGINT).expect("query SIGINT");
    let prev_term = present_action(libc::SIGTERM);
    // Restore the true pre-test SIGINT action after `_replaced` drops.
    let _outer_int = ActionGuard {
        signal: libc::SIGINT,
        previous: prev_int,
    };
    let other = other_handler as *const () as libc::sighandler_t;
    {
        let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");
        let _replaced = ActionGuard::install(libc::SIGINT, other);
        // Simulate `SIGTERM` restored so a `delivered != signal` bug reraises `SIGINT`.
        let _term_restored = ActionGuard::install(libc::SIGTERM, prev_term.expect("prev SIGTERM"));
        restore_termios_on_signal(libc::SIGINT);
        assert_state_active();
        assert_eq!(OTHER_HITS.load(Ordering::SeqCst), 0, "must not reraise");
        assert_eq!(present_action(libc::SIGINT), Some(other), "must keep ext");
        assert_eq!(present_action(libc::SIGTERM), prev_term, "keep SIGTERM");
        assert_ne!(get_termios(slave_fd).c_lflag & libc::ECHO, 0, "ECHO on");
        drop(_term_restored);
        drop(guard);
        // SAFETY: Confirms the replacement handler stays active and executes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0, "raise SIGINT");
        assert_eq!(OTHER_HITS.load(Ordering::SeqCst), 1);
    }
    drop(_outer_int);
    assert_eq!(present_action(libc::SIGINT), Some(prev_int.sa_sigaction));
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn handler_while_idle_is_a_noop_and_preserves_errno() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
    let prev_int = present_action(libc::SIGINT);
    set_errno(SENTINEL_ERRNO);
    restore_termios_on_signal(libc::SIGINT);
    assert_eq!(get_errno(), SENTINEL_ERRNO, "idle handler must keep errno");
    assert_eq!(present_action(libc::SIGINT), prev_int);
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn arming_state_blocks_readers_and_second_owner() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    assert_ne!(ARMING, IDLE, "ARMING must be distinct from IDLE");
    STATE.store(ARMING, Ordering::Release);
    assert!(!try_acquire_reader(), "ARMING must reject readers");
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");
    assert!(!guard.owns_signals, "ARMING must prevent claiming signals");
    drop(guard);
    STATE.store(IDLE, Ordering::Release);
}

#[test]
fn drop_waits_for_inflight_signal_reader() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let pty = open_pty();
    let slave_fd = pty.slave.as_raw_fd();
    set_echo_on(slave_fd);
    let guard = HiddenTyping::start_on(slave_fd).expect("start_on PTY");

    // Hold a synthetic reader count so `Drop` must spin in `DISARMING`.
    STATE.fetch_add(1, Ordering::AcqRel);
    let dropper = thread::spawn(move || drop(guard));
    thread::sleep(Duration::from_millis(20));
    assert_eq!(
        STATE.load(Ordering::Acquire) & STATE_MASK,
        DISARMING,
        "Drop must wait in DISARMING while reader count is non-zero"
    );
    STATE.fetch_sub(1, Ordering::Release);
    dropper.join().expect("join dropper");
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
}

#[test]
fn nested_guard_keeps_first_signal_owner() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let first_pty = open_pty();
    let second_pty = open_pty();
    set_echo_on(first_pty.slave.as_raw_fd());
    set_echo_on(second_pty.slave.as_raw_fd());
    let prev_int = present_action(libc::SIGINT);

    let first = HiddenTyping::start_on(first_pty.slave.as_raw_fd()).expect("first guard");
    let second = HiddenTyping::start_on(second_pty.slave.as_raw_fd()).expect("second guard");
    assert!(!second.owns_signals, "second guard must not claim signals");
    drop(second);

    assert_eq!(STATE.load(Ordering::Acquire), ACTIVE);
    assert_eq!(present_action(libc::SIGINT), Some(handler_addr()));
    assert_ne!(
        get_termios(second_pty.slave.as_raw_fd()).c_lflag & libc::ECHO,
        0,
        "second guard drop must still restore its own PTY"
    );
    drop(first);
    assert_eq!(STATE.load(Ordering::Acquire), IDLE);
    assert_eq!(present_action(libc::SIGINT), prev_int);
}

#[test]
fn non_terminal_fd_returns_none() {
    let _lock = TEST_LOCK.lock().expect("test lock");
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` holds 2 writable descriptors.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe failed");
    // SAFETY: Descriptors returned by `pipe` are valid and owned here.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (_read, _write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    assert!(
        HiddenTyping::start_on(fds[0]).is_none(),
        "pipe fd must return None"
    );
    // SAFETY: An all-zero `libc::termios` is valid to pass to `tcsetattr`,
    // which rejects the pipe descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let zeroed: libc::termios = unsafe { mem::zeroed() };
    assert!(
        !apply_termios(fds[0], &zeroed),
        "pipe fd must fail tcsetattr"
    );
}

#[test]
fn retry_eintr_retries_only_interrupted_calls() {
    let mut attempts = 0;
    assert!(retry_eintr(|| {
        attempts += 1;
        if attempts < 3 {
            set_errno(libc::EINTR);
            -1
        } else {
            0
        }
    }));
    assert_eq!(attempts, 3, "must retry EINTR until call succeeds");

    let mut non_eintr = 0;
    assert!(!retry_eintr(|| {
        non_eintr += 1;
        set_errno(libc::ENOTTY);
        -1
    }));
    assert_eq!(non_eintr, 1, "must stop immediately on non-EINTR error");

    let mut exhausted = 0;
    assert!(!retry_eintr(|| {
        exhausted += 1;
        set_errno(libc::EINTR);
        -1
    }));
    assert_eq!(exhausted, 4, "must stop after bounded EINTR retries");
}
