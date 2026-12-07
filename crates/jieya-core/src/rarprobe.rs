//! RAR 密码进程内快筛：直接用 unrar 库校验首个文件，不为每个候选起 7z 进程。
//!
//! 为什么要这层：每个候选起一个 7z 进程，在 Windows 上光是创建进程 + 杀软扫描
//! 就要 16～20 ms，28 个候选实测 470 ms（并发 2～16 线程几乎一样快，说明瓶颈
//! 在进程创建本身而不是 CPU）。unrar 在进程内做同一件事只要 5～10 ms：
//! KDF（RAR5 是 PBKDF2-HMAC-SHA256）+ 首个块 AES 解密，没有进程和包头重扫。
//!
//! 只负责“密码对不对”，正式解压仍交给 7z；只有 unrar 明确报 `BadPassword`
//! 才判错，其它任何异常都返回 `Unsupported` 让上层回退 7z，避免误杀正确密码。

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use unrar::error::{Code, UnrarError};
use unrar::Archive;

/// 列目录上限：条目再多也没有 UI 意义，读到这里就停
const MAX_LISTED: usize = 200_000;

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

fn classify(err: &UnrarError, password: &str) -> Probe {
    match err.code {
        Code::BadPassword => Probe::Wrong,
        // 空密码时 unrar 直接说「没给密码」，等价于这个候选是错的；
        // 有密码还报这个，说明 unrar 没吃透结构，交给 7z
        Code::MissingPassword if password.is_empty() => Probe::Wrong,
        _ => Probe::Unsupported(format!("{err}")),
    }
}

/// 进程内读头：替代 `7z l -slt` 子进程（在 Windows 上仅创建进程就要 ~27 ms）。
///
/// 返回 `None` 表示「别用我，回退 7z」：不是 RAR、分卷包（unrar 列目录只看当前卷）、
/// 或者 unrar 报了我们没见过的错。头加密的包照样返回 `Some`，只是把
/// `needs_password_for_listing` 置 true、条目表留空——和 7z 那边的降级形态一致。
pub fn read_info(archive: &Path) -> Option<crate::models::ArchiveInfo> {
    use crate::detect::{looks_like_rar, sniff_format, volume_group_total, volume_info};

    if !looks_like_rar(archive) {
        return None;
    }
    // 分卷交给 7z：它会把整组卷都列出来，unrar 的列目录模式只看当前这一卷
    if volume_info(archive).is_some() {
        return None;
    }

    let (archive_size, volume_count) = volume_group_total(archive);
    let mut format_name = sniff_format(archive).to_ascii_uppercase();
    if format_name.is_empty() {
        format_name = "RAR".into();
    }
    let mut info = crate::models::ArchiveInfo {
        path: archive.to_path_buf(),
        format_name,
        archive_size,
        volume_count,
        ..Default::default()
    };

    let cursor = match Archive::new(archive).open_for_listing() {
        Ok(c) => c,
        Err(e) => {
            if std::env::var_os("JIEYA_TRACE").is_some() {
                eprintln!("[trace] open_for_listing 失败: code={:?} {e}", e.code);
            }
            return match e.code {
                Code::MissingPassword | Code::BadPassword => {
                    info.needs_password_for_listing = true;
                    Some(info)
                }
                _ => None,
            };
        }
    };

    for entry in cursor {
        let header = match entry {
            Ok(h) => h,
            // 读到一半出错就给回 7z，绝不用半截条目表去算大小。
            // 例外：头加密的包从这里才报「没给密码」（open 阶段是能过的），
            // 这就是 7z 那边的「空密码列不出目录」，条目表留空即可。
            Err(e) => {
                if std::env::var_os("JIEYA_TRACE").is_some() {
                    eprintln!("[trace] 列目录中断: code={:?} {e}", e.code);
                }
                return match e.code {
                    Code::MissingPassword | Code::BadPassword => {
                        info.needs_password_for_listing = true;
                        info.entries.clear();
                        info.file_count = 0;
                        info.dir_count = 0;
                        info.total_uncompressed = 0;
                        info.flag_encrypted = false;
                        Some(info)
                    }
                    _ => None,
                };
            }
        };
        let encrypted = header.is_encrypted();
        if encrypted {
            info.flag_encrypted = true;
        }
        let item = crate::models::ArchiveEntry {
            path: header.filename.display().to_string(),
            size: header.unpacked_size,
            is_dir: header.is_directory(),
            encrypted,
        };
        if item.is_dir {
            info.dir_count += 1;
        } else {
            info.file_count += 1;
            info.total_uncompressed += item.size;
        }
        info.entries.push(item);
        if info.entries.len() >= MAX_LISTED {
            break;
        }
    }
    Some(info)
}

/// 校验一个候选：打开包 → 找到第一个有内容的文件 → 整条校验（不落盘、不缓冲）。
/// 目录加密的包在 open 阶段就会报 `BadPassword`；只加密文件的包在读数据时报。
///
/// 这里用 `test()` 而不是 `read()`：两者在 unrar 侧都是 `Operation::Test`，
/// 但 `read()` 走 `ReadToVec`，会把整条数据累加进 `Vec<u8>`——首个文件是十几 G 的
/// 视频时，一个候选就要吃掉十几 G 内存，并行段 16 线程更是直接 OOM。
pub fn verify(archive: &Path, password: &str) -> Probe {
    let mut cursor = match Archive::with_password(archive, password).open_for_processing() {
        Ok(c) => c,
        Err(e) => return classify(&e, password),
    };

    loop {
        let header = match cursor.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => return Probe::Unsupported("没有可读条目".into()),
            Err(e) => return classify(&e, password),
        };
        let entry = header.entry();
        if entry.is_file() && entry.unpacked_size > 0 {
            // test()：unrar 解完并校验 CRC，但数据不经过 Rust 侧的 Vec
            return match header.test() {
                Ok(_) => Probe::Match,
                Err(e) => classify(&e, password),
            };
        }
        cursor = match header.skip() {
            Ok(c) => c,
            Err(e) => return classify(&e, password),
        };
    }
}

/// 先串行试这么多个：实测命中最常见就在前 1～3 个，16 个线程的创建/争锁
/// 反而比串行慢（同一批候选：1 线程 59 ms、16 线程 106 ms）。
const SERIAL_HEAD: usize = 4;

/// 快筛：前 `SERIAL_HEAD` 个串行（命中即停），剩下的才并行。
///
/// unrar 的 C++ 侧有全局状态，并行度有限（同一批 28 个错密码：串行 514 ms、
/// 16 线程 201 ms，约 2 倍）；所以「开头大概率命中」用串行、剩下的用并行，两段都占便宜。
pub fn probe_candidates(archive: &Path, candidates: &[String], threads: usize) -> Batch {
    if candidates.is_empty() {
        return Batch::Failed("没有可试的候选密码".into());
    }

    let head = candidates.len().min(SERIAL_HEAD);
    for pwd in &candidates[..head] {
        match verify(archive, pwd) {
            Probe::Match => return Batch::Found(pwd.clone()),
            Probe::Wrong => {}
            // 头几个就不认这个包，后面再试也是一样的结论，直接交给 7z
            Probe::Unsupported(msg) => return Batch::Unsupported(msg),
        }
    }

    let rest = &candidates[head..];
    if rest.is_empty() {
        return Batch::AllWrong(head);
    }

    let threads = threads.clamp(1, 16).min(rest.len());
    let cursor = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let tried = AtomicUsize::new(0);
    let found: Mutex<Option<String>> = Mutex::new(None);
    let unsupported: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let index = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(pwd) = rest.get(index) else {
                    break;
                };
                match verify(archive, pwd) {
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
        let tried = head + tried.load(Ordering::Relaxed);
        if tried > 0 {
            Batch::AllWrong(tried)
        } else {
            Batch::Failed("没有可试的候选密码".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_bad_password() {
        let err = UnrarError::from(Code::BadPassword, unrar::error::When::Process);
        assert_eq!(classify(&err, "x"), Probe::Wrong);
    }

    #[test]
    fn classify_other_is_unsupported() {
        let err = UnrarError::from(Code::BadData, unrar::error::When::Process);
        assert!(matches!(classify(&err, "x"), Probe::Unsupported(_)));
    }

    #[test]
    fn classify_missing_password_only_means_wrong_for_empty() {
        let err = UnrarError::from(Code::MissingPassword, unrar::error::When::Open);
        assert_eq!(classify(&err, ""), Probe::Wrong);
        assert!(matches!(classify(&err, "abc"), Probe::Unsupported(_)));
    }
}
