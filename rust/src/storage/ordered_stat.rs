//! Ordered, bounded metadata scans. Retain raw paths even on non-UTF8 file systems.
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io::{self, BufRead};
use std::os::unix::ffi::OsStrExt;
use std::sync::mpsc::sync_channel;

const CHUNK: usize = 128;
type Batch = Vec<Vec<u8>>;
fn read_batch(reader: &mut impl BufRead) -> io::Result<Batch> {
    let mut rows = Vec::with_capacity(CHUNK);
    while rows.len() < CHUNK {
        let mut line = Vec::new();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if !line.is_empty() {
            rows.push(line);
        }
    }
    Ok(rows)
}
fn lookup(path: &[u8]) -> io::Result<Metadata> {
    fs::symlink_metadata(OsStr::from_bytes(path))
}
pub fn visit(
    mut reader: impl BufRead,
    mut emit: impl FnMut(&[u8], io::Result<Metadata>) -> io::Result<()>,
) -> io::Result<()> {
    let mut first = read_batch(&mut reader)?;
    let mut second = if first.len() == CHUNK {
        read_batch(&mut reader)?
    } else {
        Vec::new()
    };
    if second.len() < CHUNK {
        for p in first.iter().chain(&second) {
            emit(p, lookup(p))?;
        }
        return Ok(());
    }
    // One helper and the caller each own a disjoint half. No detached work
    // on early return; the worker has room for exactly one completion.
    std::thread::scope(|scope| {
        let (tx, rx) = sync_channel::<Batch>(1);
        let (done, results) = sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("sb-stat".into())
            .spawn_scoped(scope, move || {
                for rows in rx {
                    let stats = rows.iter().map(|p| lookup(p)).collect::<Vec<_>>();
                    if done.send((rows, stats)).is_err() {
                        break;
                    }
                }
            });
        if worker.is_err() {
            for p in first.iter().chain(&second) {
                emit(p, lookup(p))?;
            }
            loop {
                let batch = read_batch(&mut reader)?;
                if batch.is_empty() {
                    return Ok(());
                }
                for p in batch {
                    emit(&p, lookup(&p))?;
                }
            }
        }
        while !first.is_empty() {
            if !second.is_empty() {
                tx.send(second)
                    .map_err(|_| io::Error::other("metadata worker stopped"))?;
            } else {
                for p in first {
                    emit(&p, lookup(&p))?;
                }
                return Ok(());
            }
            for p in first {
                emit(&p, lookup(&p))?;
            }
            let (rows, stats) = results
                .recv()
                .map_err(|_| io::Error::other("metadata worker disconnected"))?;
            for (p, m) in rows.iter().zip(stats) {
                emit(p, m)?;
            }
            first = read_batch(&mut reader)?;
            second = read_batch(&mut reader)?;
        }
        drop(tx);
        Ok(())
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order_errors_and_eof() {
        for count in [0, 1, 127, 128, 255, 256, 257, 385, 512, 997] {
            let mut data = Vec::new();
            for i in 0..count {
                data.extend_from_slice(if i % 2 == 0 {
                    b"/dev/null\r\n\n"
                } else {
                    b"/no-such-\xff\n"
                });
            }
            let mut n = 0;
            visit(&data[..], |p, m| {
                if n % 2 == 0 {
                    assert_eq!(p, b"/dev/null");
                    assert!(m.is_ok());
                } else {
                    assert_eq!(p, b"/no-such-\xff");
                    assert!(m.is_err());
                }
                n += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(n, count);
        }
    }
    #[test]
    fn early_abort_joins_worker() {
        let input = b"/dev/null\n".repeat(512);
        assert!(visit(&input[..], |_, _| Err(io::Error::other("abort"))).is_err());
    }
}
