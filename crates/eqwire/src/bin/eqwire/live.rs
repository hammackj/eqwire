//! `eqwire live`: the game's traffic as it happens, through `eqwire-sniff`,
//! kept in the store.
//!
//! The sniffer holds the privilege to see traffic, not this program (see
//! `eqwire::live`). It is looked for at `$EQWIRE_SNIFF`, then where
//! `packaging/install-sniffer.sh` puts it (`~/.local/libexec/eqwire/`),
//! then beside this program.
//!
//! What a packet settles on its own is kept as it arrives
//! ([`eqwire::session`]). With `--record DIR`, the game's conversations are
//! also written to a pcap file there, and when the session ends that file
//! is read like `eqwire collect` would, for everything a live reader
//! cannot keep. The recording is the raw traffic: unlike the store, it
//! holds chat and other players' names, so keep it to yourself.
//!
//! Ctrl-C ends the session cleanly.

use anyhow::{bail, Context, Result};
use eqwire::capture::Datagram;
use eqwire::record::{self, Recorder};
use eqwire::session::Session;
use eqwire::stream::{Decoder, Flow};
use eqwire_store::{Record, Store, Tally};
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::{Duration, Instant};

/// How often what has been read is written to the store.
const EVERY: Duration = Duration::from_millis(500);
/// How often a summary line is printed while packets arrive.
const REPORT_EVERY: Duration = Duration::from_secs(30);
/// Datagrams read from the sniffer and not yet handled.
const QUEUED: usize = 4096;

static STOP: AtomicBool = AtomicBool::new(false);

enum Msg {
    Packet(Datagram, Vec<u8>),
    Ended(Option<String>),
}

/// Where the sniffer is, if anywhere.
fn find_sniffer() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("EQWIRE_SNIFF").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let installed = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".local/libexec/eqwire/eqwire-sniff"));
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| Some(e.parent()?.join("eqwire-sniff")));
    [installed, beside]
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
fn catch_ctrl_c() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }
    let handler: extern "C" fn(libc::c_int) = on_signal;
    // SAFETY: the handler only stores to an atomic, which is
    // async-signal-safe; `signal` touches no memory of ours.
    unsafe {
        libc::signal(libc::SIGINT, handler as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handler as libc::sighandler_t);
    }
}

#[cfg(not(target_os = "linux"))]
fn catch_ctrl_c() {}

/// What `--record` is writing.
struct Recording {
    path: PathBuf,
    recorder: Recorder<BufWriter<std::fs::File>>,
}

/// Seconds since 1970, for a recording's name.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Default)]
struct Totals {
    datagrams: u64,
    records: usize,
    tally: Tally,
}

impl Totals {
    fn add(&mut self, t: &Tally) {
        self.tally.new += t.new;
        self.tally.changed += t.changed;
        self.tally.same += t.same;
        self.tally.kept_complete += t.kept_complete;
    }

    fn line(&self) -> String {
        format!(
            "{} datagrams, {} sightings: {} new, {} changed, {} unchanged",
            self.datagrams, self.records, self.tally.new, self.tally.changed, self.tally.same
        )
    }
}

pub fn live(args: &[String], usage: &str) -> Result<()> {
    let (mut game, mut db, mut record_dir) = ("eq".to_string(), None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--game" => game = it.next().context("--game needs eq or eql")?.clone(),
            "--db" => db = Some(PathBuf::from(it.next().context("--db needs a file")?)),
            "--record" => {
                record_dir = Some(PathBuf::from(
                    it.next().context("--record needs a directory")?,
                ))
            }
            _ => bail!("unknown option {a}\n{usage}"),
        }
    }
    let game: &'static str = match game.as_str() {
        "eq" => "eq",
        "eql" => "eql",
        _ => bail!("--game is eq (EverQuest) or eql (EverQuest Legends), not {game:?}"),
    };
    if !cfg!(target_os = "linux") && std::env::var_os("EQWIRE_SNIFF").is_none() {
        bail!("live capture is Linux only so far; capture to a file and use `eqwire collect`");
    }
    let path = db
        .or_else(Store::default_path)
        .context("no home directory to keep the store in; pass --db FILE")?;
    let mut store = Store::open(&path)?;
    let sniffer = find_sniffer().context(
        "eqwire-sniff is not installed: run packaging/install-sniffer.sh once \
         (it asks for sudo to let the sniffer see traffic), or set EQWIRE_SNIFF",
    )?;
    let mut recording = match &record_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            let path = dir.join(format!("eqwire-{game}-{}.pcap", unix_now()));
            let file = std::fs::File::create(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            Some(Recording {
                recorder: Recorder::new(BufWriter::new(file))?,
                path,
            })
        }
        None => None,
    };

    catch_ctrl_c();
    let mut child = std::process::Command::new(&sniffer)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", sniffer.display()))?;
    let mut stderr = child.stderr.take().expect("piped");
    let mut frames = eqwire::live::Frames::new(child.stdout.take().expect("piped"));
    let (tx, rx) = sync_channel(QUEUED);
    std::thread::Builder::new()
        .name("eqwire-read".into())
        .spawn(move || loop {
            let msg = match frames.next_datagram() {
                Ok(Some(d)) => Msg::Packet(d, frames.last_ip().to_vec()),
                Ok(None) => Msg::Ended(None),
                Err(e) => Msg::Ended(Some(e.to_string())),
            };
            let end = matches!(msg, Msg::Ended(_));
            if tx.send(msg).is_err() || end {
                return;
            }
        })?;
    eprintln!(
        "listening ({game}) through {}; storing in {}. Log in or zone; Ctrl-C to stop.",
        sniffer.display(),
        path.display()
    );

    let mut session = Session::new(game);
    let mut dec = Decoder::new();
    let mut packets = Vec::new();
    let mut batch: Vec<Record> = Vec::new();
    let mut totals = Totals::default();
    let (mut last_tick, mut last_report) = (Instant::now(), Instant::now());
    let ended = loop {
        if STOP.load(Ordering::SeqCst) {
            break None;
        }
        match rx.recv_timeout(EVERY.saturating_sub(last_tick.elapsed())) {
            Ok(Msg::Packet(d, ip)) => {
                totals.datagrams += 1;
                dec.feed(&d, &mut packets);
                for p in packets.drain(..) {
                    session.read(&p, &mut batch);
                }
                if let Some(r) = recording.as_mut() {
                    let flow = Flow {
                        src: d.src,
                        dst: d.dst,
                    };
                    let is_game = session.is_game(flow) || record::keyed_and_decoding(&dec, flow);
                    r.recorder.offer(&d, &ip, is_game)?;
                }
            }
            Ok(Msg::Ended(e)) => break e,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break None,
        }
        if last_tick.elapsed() >= EVERY {
            last_tick = Instant::now();
            session.tick(&mut batch);
            totals.records += batch.len();
            totals.add(&store.put_all(&batch)?);
            batch.clear();
            if let Some(r) = recording.as_mut() {
                r.recorder.flush()?;
            }
            if last_report.elapsed() >= REPORT_EVERY && totals.datagrams > 0 {
                last_report = Instant::now();
                eprintln!("{}", totals.line());
            }
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    session.tick(&mut batch);
    totals.records += batch.len();
    totals.add(&store.put_all(&batch)?);
    let mut err = String::new();
    let _ = stderr.read_to_string(&mut err);
    let err = err.trim();
    if !err.is_empty() && !STOP.load(Ordering::SeqCst) {
        eprintln!("{err}");
    }
    if let Some(e) = ended {
        eprintln!("reading eqwire-sniff failed: {e}");
    }
    eprintln!("{}", totals.line());
    if let Some(mut r) = recording {
        r.recorder.flush()?;
        drop(r.recorder);
        read_recording(&mut store, &r.path, game)?;
    }
    Ok(())
}

/// Read a closed recording as `eqwire collect` would, for the kinds a live
/// reader does not keep.
fn read_recording(store: &mut Store, path: &Path, game: &str) -> Result<()> {
    let (datagrams, _) = eqwire::capture::read(path)?;
    let mut dec = Decoder::new();
    let mut packets = Vec::new();
    for d in &datagrams {
        dec.feed(d, &mut packets);
    }
    let counted = if game == "eq" {
        eqwire::collect::counted_npcs(store.keys(game)?)
    } else {
        Default::default()
    };
    let records = eqwire::collect::records(&packets, game, &counted)?;
    let t = store.put_all(&records)?;
    eprintln!(
        "{}: {} sightings: {} new, {} changed, {} unchanged",
        path.display(),
        records.len(),
        t.new,
        t.changed,
        t.same
    );
    Ok(())
}
