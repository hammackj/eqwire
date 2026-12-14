//! eqwire-sniff: this machine's UDP packets, as they happen, to stdout.
//!
//! The collector runs this and decodes what it writes; nothing is saved.
//! It is its own small program because seeing other programs' traffic takes
//! `CAP_NET_RAW`, and that is better held by twenty lines than by a window.
//! `packaging/install-sniffer.sh` installs it with that one capability.
//!
//! It opens the socket, gives the capability up, and from then on only
//! copies packets: UDP only (filtered in the kernel), and not the login or
//! chat servers' ports, which never carry game data. Output is frames as
//! `eqwire::live` describes them. It exits when its reader goes away.

#[cfg(target_os = "linux")]
fn main() {
    use eqwire::live::{self, Socket};
    use eqwire::stream::ignored_port;
    use std::io::Write;

    let sock = match Socket::open() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("eqwire-sniff: {e}");
            std::process::exit(3);
        }
    };
    if let Err(e) = live::drop_privileges() {
        eprintln!("eqwire-sniff: could not give up CAP_NET_RAW: {e}");
        std::process::exit(4);
    }
    // A capability binary does not keep a parent-death signal, so notice a
    // collector that died without closing the pipe by being re-parented.
    // SAFETY: getppid takes nothing, cannot fail and touches no memory.
    let parent = unsafe { libc::getppid() };
    let mut out = std::io::stdout().lock();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("eqwire-sniff: {e}");
                std::process::exit(1);
            }
        };
        // SAFETY: as above.
        if unsafe { libc::getppid() } != parent {
            return;
        }
        let ip = &buf[..n];
        // Ports are read straight from the header; anything odd goes on to
        // the reader, which skips what it cannot use.
        if ip.len() >= 28 && ip[0] >> 4 == 4 {
            let ihl = (ip[0] & 0x0f) as usize * 4;
            if ip.len() >= ihl + 4 {
                let sport = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]);
                let dport = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
                if ignored_port(sport) || ignored_port(dport) {
                    continue;
                }
            }
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        if live::write_frame(&mut out, ts, ip)
            .and_then(|_| out.flush())
            .is_err()
        {
            // The collector closed the pipe: it quit, or stopped listening.
            return;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("eqwire-sniff: live capture is Linux only so far");
    std::process::exit(2);
}
