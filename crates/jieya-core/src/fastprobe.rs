//! 7z 密码快筛：纯 Rust 直接读一个加密条目，不启动 7z 进程。
//!
//! 只负责“密码对不对”，正式解压仍交给 7z。这样既省掉命令行进程和
//! 19GB 包头的反复扫描，又不用自己实现 BCJ2/PPMd/分卷这些边缘格式。

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use sevenz_rust2::{ArchiveReader, Error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Match,
    Wrong,
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Batch {
    Found(String),
    AllWrong(usize),
    Unsupported(String),
    Failed(String),
}

/// 密码错的判定要宽一点：7zAES 解出来的头部/条目是乱码，库报的往往是
/// “invalid LZMA2 control byte” 这类解码错误或 CRC 不符，而不是 MaybeBadPassword。
fn is_wrong_password(err: &Error) -> bool {
    match err {
        Error::MaybeBadPassword(_) | Error::PasswordRequired => true,
        Error::NextHeaderCrcMismatch | Error::ChecksumVerificationFailed => true,
        Error::Io(e, _) => e.kind() == std::io::ErrorKind::InvalidData,
        _ => false,
    }
}

/// 选一个用来验密码的条目：优先最小（解码最便宜），有逐条加密时优先加密条目。
/// 头部加密的包用不到这一步，见 `header_only`。
fn test_entry(reader: &ArchiveReader<std::fs::File>) -> Option<String> {
    let archive = reader.archive();
    let pick = |only_encrypted: bool| {
        archive
            .files
            .iter()
            .enumerate()
            .filter(|(i, f)| {
                f.has_stream() && f.size() > 0 && (!only_encrypted || archive.is_file_encrypted(*i))
            })
            .min_by_key(|(_, f)| f.size())
            .map(|(_, f)| f.name().to_string())
    };
    pick(true).or_else(|| pick(false))
}

/// 返回 `Match` / `Wrong`；结构不支持时返回 `Unsupported`，调用方回退 7z。
///
/// `header_only`：头部加密（不给密码连目录都列不出来）的包，头部解得开、
/// 能正常解析就说明密码对，没必要再去解包体——一个 1.4 GB 的条目光解码
/// 就要十几秒，等于每次试密码都白读一遍全包。
pub fn verify(archive: &Path, password: &str, header_only: bool) -> Probe {
    let mut reader = match ArchiveReader::open(archive, password.into()) {
        Ok(r) => r,
        Err(e) if is_wrong_password(&e) => return Probe::Wrong,
        Err(e) => return Probe::Unsupported(format!("{e:?}")),
    };

    if header_only {
        return Probe::Match;
    }

    let Some(name) = test_entry(&reader) else {
        return Probe::Unsupported("没有可读条目".into());
    };

    match reader.read_file(&name) {
        Ok(_) => Probe::Match,
        Err(e) if is_wrong_password(&e) => Probe::Wrong,
        Err(e) => Probe::Unsupported(format!("{e:?}")),
    }
}

/// 多线程快筛。命中就立刻返回（不等同批其它候选跑完）；
/// 全部错误返回 `AllWrong`；任一候选遇到不支持的结构就返回 `Unsupported`，让上层回退 7z。
pub fn probe_candidates(
    archive: &Path,
    candidates: &[String],
    threads: usize,
    header_only: bool,
) -> Batch {
    if candidates.is_empty() {
        return Batch::Failed("没有可试的候选密码".into());
    }
    // KDF 是 CPU 密集型，线程数超过候选数只是空转
    let threads = threads.clamp(1, 16).min(candidates.len());
    let cursor = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let tried = AtomicUsize::new(0);
    let found: Mutex<Option<String>> = Mutex::new(None);
    let unsupported: Mutex<Option<String>> = Mutex::new(None);

    // 共享游标 + 停止位：谁先命中就置位，其余线程在下一个检查点自己退出，
    // 不用等整批 join —— 首个候选就对时几乎没有等待。
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let index = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(pwd) = candidates.get(index) else {
                    break;
                };
                match verify(archive, pwd, header_only) {
                    Probe::Match => {
                        tried.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut slot) = found.lock() {
                            if slot.is_none() {
                                *slot = Some(pwd.clone());
                            }
                        }
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Probe::Wrong => {
                        tried.fetch_add(1, Ordering::Relaxed);
                    }
                    Probe::Unsupported(msg) => {
                        if let Ok(mut slot) = unsupported.lock() {
                            if slot.is_none() {
                                *slot = Some(msg);
                            }
                        }
                    }
                }
            });
        }
    });

    if let Some(pwd) = found.into_inner().unwrap_or(None) {
        Batch::Found(pwd)
    } else if let Some(msg) = unsupported.into_inner().unwrap_or(None) {
        Batch::Unsupported(msg)
    } else {
        let tried = tried.load(Ordering::Relaxed);
        if tried > 0 {
            Batch::AllWrong(tried)
        } else {
            Batch::Failed("没有可试的候选密码".into())
        }
    }
}
