//! RAR 密码进程内快筛：直接用 unrar 库解首个文件块，不再为每个候选起 7z 进程。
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

/// 校验一个候选：打开包 → 找到第一个有内容的文件 → 读第一块。
/// 目录加密的包在 open 阶段就会报 `BadPassword`；只加密文件的包在读数据时报。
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
            return match header.read() {
                Ok((data, _)) => {
                    if data.is_empty() {
                        Probe::Unsupported("首块为空".into())
                    } else {
                        Probe::Match
                    }
                }
                Err(e) => classify(&e, password),
            };
        }
        cursor = match header.skip() {
            Ok(c) => c,
            Err(e) => return classify(&e, password),
        };
    }
}

/// 多线程快筛：共享游标 + 命中即停。命中返回 `Found`；
/// 全部 `BadPassword` 返回 `AllWrong`；遇到不支持的结构返回 `Unsupported`。
pub fn probe_candidates(archive: &Path, candidates: &[String], threads: usize) -> Batch {
    if candidates.is_empty() {
        return Batch::Failed("没有可试的候选密码".into());
    }
    let threads = threads.clamp(1, 16).min(candidates.len());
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
                let Some(pwd) = candidates.get(index) else {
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
        let tried = tried.load(Ordering::Relaxed);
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
