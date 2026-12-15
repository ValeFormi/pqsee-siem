//! Interactive terminal input for the `--tui` live view.
//!
//! Raw mode and key decoding by hand, on the `libc` and `windows-sys`
//! dependencies pqsee already has: no new crate, so the binary stays small.
//! The reader thread turns stdin bytes into [`Key`] events; arrow keys
//! arrive as escape sequences on Unix and as 0xE0-prefixed codes on Windows.

use std::io::Read;
use std::sync::mpsc::{Receiver, channel};

/// One key of the live view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// q, or Ctrl-C in raw mode: end the capture so the report is written.
    Quit,
    /// p: freeze the view (the capture continues).
    Pause,
    /// l or Tab: return to the plain stack.
    Layers,
    /// Number keys jump directly to a TCP/IP layer.
    Layer(u8),
    /// Left/right or [ and ]: change the inspected layer.
    PreviousLayer,
    NextLayer,
    /// Page through a long list of algorithms.
    PageUp,
    PageDown,
    /// d: toggle the selected row’s inline details.
    ToggleDetail,
    /// c: toggle the rolling PQC chart.
    ToggleChart,
    /// h: show or hide the wire header bytes (algorithm headers only).
    ToggleWire,
    /// + (or =): redraw more often.
    Faster,
    /// - (or _): redraw less often.
    Slower,
    /// ?: show or hide the key help.
    Help,
    /// s: write the current frame to pqsee-live-snapshot.txt.
    Snapshot,
    /// Up arrow or k: select the previous measure.
    ScrollUp,
    /// Down arrow or j: select the next measure.
    ScrollDown,
    /// t: show the upgrade targets in place of the recent events.
    Targets,
    /// r: mask or show the server names and addresses.
    Redact,
    /// v: switch between the classic and the NEON theme.
    Theme,
}

/// Decodes one key at the head of `bytes`, returning it and the bytes it
/// used. `None` with 0 used means the bytes are a partial escape sequence.
pub fn parse_key(bytes: &[u8]) -> (Option<Key>, usize) {
    match bytes.first() {
        None => (None, 0),
        Some(b'q') | Some(b'Q') | Some(0x03) => (Some(Key::Quit), 1),
        Some(b'p') | Some(b'P') => (Some(Key::Pause), 1),
        Some(b'1'..=b'4') => (Some(Key::Layer(bytes[0] - b'0')), 1),
        Some(b'l') | Some(b'L') | Some(b'\t') => (Some(Key::Layers), 1),
        Some(b'[') => (Some(Key::PreviousLayer), 1),
        Some(b']') => (Some(Key::NextLayer), 1),
        Some(b',') => (Some(Key::PageUp), 1),
        Some(b'.') => (Some(Key::PageDown), 1),
        Some(b'd') | Some(b'D') => (Some(Key::ToggleDetail), 1),
        Some(b'c') | Some(b'C') => (Some(Key::ToggleChart), 1),
        Some(b'h') | Some(b'H') => (Some(Key::ToggleWire), 1),
        Some(b'+') | Some(b'=') => (Some(Key::Faster), 1),
        Some(b'-') | Some(b'_') => (Some(Key::Slower), 1),
        Some(b'?') => (Some(Key::Help), 1),
        Some(b's') | Some(b'S') => (Some(Key::Snapshot), 1),
        Some(b't') | Some(b'T') => (Some(Key::Targets), 1),
        Some(b'r') | Some(b'R') => (Some(Key::Redact), 1),
        Some(b'v') | Some(b'V') => (Some(Key::Theme), 1),
        Some(b'k') => (Some(Key::ScrollUp), 1),
        Some(b'j') => (Some(Key::ScrollDown), 1),
        Some(b'\x1b') => match bytes.get(1) {
            None => (None, 0),
            Some(b'[') | Some(b'O') => match bytes.get(2) {
                None => (None, 0),
                Some(b'A') => (Some(Key::ScrollUp), 3),
                Some(b'B') => (Some(Key::ScrollDown), 3),
                Some(b'C') => (Some(Key::NextLayer), 3),
                Some(b'D') => (Some(Key::PreviousLayer), 3),
                Some(b'5' | b'6') if bytes.len() < 4 => (None, 0),
                Some(b'5' | b'6') if bytes[3] == b'~' => (Some(if bytes[2] == b'5' { Key::PageUp } else { Key::PageDown }), 4),
                Some(_) => (None, 3),
            },
            Some(_) => (Some(Key::Help), 1),
        },
        // Windows console arrow keys: a 0xE0 or 0x00 prefix, then a code.
        Some(0xe0) | Some(0x00) => match bytes.get(1) {
            None => (None, 0),
            Some(0x4b) => (Some(Key::PreviousLayer), 2),
            Some(0x4d) => (Some(Key::NextLayer), 2),
            Some(0x49) => (Some(Key::PageUp), 2),
            Some(0x51) => (Some(Key::PageDown), 2),
            Some(0x48) => (Some(Key::ScrollUp), 2),
            Some(0x50) => (Some(Key::ScrollDown), 2),
            Some(_) => (None, 2),
        },
        Some(_) => (None, 1),
    }
}

/// Starts the stdin reader thread and returns its channel. The thread is
/// detached (it blocks on stdin) and ends with the process.
pub fn spawn_keys() -> Receiver<Key> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut pending: Vec<u8> = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match stdin.read(&mut byte) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    pending.push(byte[0]);
                    loop {
                        let (key, used) = parse_key(&pending);
                        if used == 0 {
                            break;
                        }
                        pending.drain(..used);
                        if let Some(key) = key {
                            if tx.send(key).is_err() {
                                return;
                            }
                        }
                        if pending.is_empty() {
                            break;
                        }
                    }
                }
            }
        }
    });
    rx
}

/// Lets the console interpret the escape sequences of the live view.
/// Windows Terminal does so already; the classic Windows console needs
/// `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on the output handle. False when
/// the console refuses, so the caller can fall back to plain lines.
pub fn enable_ansi() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::*;
        let handle = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        let mut mode = 0u32;
        if handle.is_null() || unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return false;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
            || unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) } != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Terminal raw mode for stdin, restored on drop. Inactive where the
/// platform has no raw mode here or stdin is not a terminal.
pub struct RawMode {
    #[cfg(unix)]
    saved: Option<libc::termios>,
    #[cfg(windows)]
    saved: Option<u32>,
    #[cfg(not(any(unix, windows)))]
    saved: (),
}

impl RawMode {
    pub fn enter() -> RawMode {
        #[cfg(unix)]
        {
            // SAFETY: tcgetattr writes into the termios we hand it.
            let mut termios: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut termios) } != 0 {
                return RawMode { saved: None };
            }
            let saved = termios;
            let mut raw = termios;
            raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
            raw.c_oflag &= !libc::OPOST;
            raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
            raw.c_cflag |= libc::CS8;
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            // SAFETY: termios was filled by tcgetattr above.
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
                return RawMode { saved: None };
            }
            RawMode { saved: Some(saved) }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::*;
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode = 0u32;
            if handle.is_null() || unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
                return RawMode { saved: None };
            }
            let raw = mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
            if unsafe { SetConsoleMode(handle, raw) } == 0 {
                return RawMode { saved: None };
            }
            RawMode { saved: Some(mode) }
        }
        #[cfg(not(any(unix, windows)))]
        {
            RawMode { saved: () }
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(saved) = &self.saved {
            // SAFETY: the termios came from tcgetattr in enter.
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved) };
        }
        #[cfg(windows)]
        if let Some(mode) = self.saved {
            use windows_sys::Win32::System::Console::*;
            let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if !handle.is_null() {
                unsafe { SetConsoleMode(handle, mode) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_decode_and_partial_sequences_wait() {
        assert_eq!(parse_key(b"q"), (Some(Key::Quit), 1));
        assert_eq!(parse_key(b"\x03"), (Some(Key::Quit), 1));
        assert_eq!(parse_key(b"4"), (Some(Key::Layer(4)), 1));
        assert_eq!(parse_key(b"5"), (None, 1));
        assert_eq!(parse_key(b"l"), (Some(Key::Layers), 1));
        assert_eq!(parse_key(b"\t"), (Some(Key::Layers), 1));
        assert_eq!(parse_key(b"\x1b[C"), (Some(Key::NextLayer), 3));
        assert_eq!(parse_key(b"\xe0K"), (Some(Key::PreviousLayer), 2));
        assert_eq!(parse_key(b"\x1b[5"), (None, 0));
        assert_eq!(parse_key(b"\x1b[5~"), (Some(Key::PageUp), 4));
        assert_eq!(parse_key(b"\x1b[6~"), (Some(Key::PageDown), 4));
        assert_eq!(parse_key(b"c"), (Some(Key::ToggleChart), 1));
        assert_eq!(parse_key(b"p"), (Some(Key::Pause), 1));
        assert_eq!(parse_key(b"t"), (Some(Key::Targets), 1));
        assert_eq!(parse_key(b"r"), (Some(Key::Redact), 1));
        assert_eq!(parse_key(b"v"), (Some(Key::Theme), 1));
        assert_eq!(parse_key(b"+"), (Some(Key::Faster), 1));
        assert_eq!(parse_key(b"_"), (Some(Key::Slower), 1));
        assert_eq!(parse_key(b"\x1b[A"), (Some(Key::ScrollUp), 3));
        assert_eq!(parse_key(b"\x1bOB"), (Some(Key::ScrollDown), 3));
        assert_eq!(parse_key(b"\x1b["), (None, 0));
        assert_eq!(parse_key(b"\x1b"), (None, 0));
        assert_eq!(parse_key(b"\x1bx"), (Some(Key::Help), 1));
        assert_eq!(parse_key(b"\xe0H"), (Some(Key::ScrollUp), 2));
        assert_eq!(parse_key(b"\xe0"), (None, 0));
        assert_eq!(parse_key(b"z"), (None, 1));
        assert_eq!(parse_key(b""), (None, 0));
    }
}
