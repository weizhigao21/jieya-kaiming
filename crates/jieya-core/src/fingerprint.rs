//! 压缩包指纹：只认字节，不认格式。
//!
//! 用途只有一个——把「这个包」和「它上次用哪把密码解开的」对上号，让改名、
//! 移动目录、重新下载之后的同一个包仍然认得出。所以指纹必须与路径、文件名、
//! 扩展名、压缩格式全部无关，只从内容里取。
//!
//! 采样「大小 + 头 64KB + 尾 64KB」做 SHA-256，取前 8 字节当 i64：
//! - 头尾正是压缩包的身份所在（格式头、加密头、ZIP 中央目录、RAR 归档尾），
//!   中间的数据段对「同名不同集」的系列包几乎没有区分度，读了也是白读；
//! - 128KB 是常数开销（本机 <1ms），不受包大小影响；
//! - 8 字节（64 位）对十万个包碰撞概率约 2.7×10⁻⁹，而且碰撞的后果只是
//!   「先试一把错的密码」——失败后照常走完全部候选，不会解错东西。

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

/// 头、尾各采样多少字节。
const SAMPLE: u64 = 64 * 1024;

/// 算一个包的指纹；读不了（权限、设备文件、被占用）就返回 `None`，
/// 调用方按「没有缓存」处理，不影响正常解压。
pub fn of(path: &Path) -> Option<i64> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();

    let mut hasher = Sha256::new();
    hasher.update(len.to_le_bytes());

    let head_len = len.min(SAMPLE);
    if head_len > 0 {
        let mut head = vec![0u8; head_len as usize];
        file.read_exact(&mut head).ok()?;
        hasher.update(&head);
    }

    // 文件比一个采样窗口长才需要单独取尾部；否则上面已经读过全份。
    if len > head_len {
        let tail_len = (len - head_len).min(SAMPLE);
        file.seek(SeekFrom::End(-(tail_len as i64))).ok()?;
        let mut tail = vec![0u8; tail_len as usize];
        file.read_exact(&mut tail).ok()?;
        hasher.update(&tail);
    }

    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    Some(i64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "jieya_fp_{tag}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.bin");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn same_bytes_same_fingerprint() {
        let a = temp_file("same_a", &vec![7u8; 300 * 1024]);
        let b = temp_file("same_b", &vec![7u8; 300 * 1024]);
        assert_eq!(of(&a), of(&b));
        assert!(of(&a).is_some());
        let _ = std::fs::remove_dir_all(a.parent().unwrap());
        let _ = std::fs::remove_dir_all(b.parent().unwrap());
    }

    #[test]
    fn tail_difference_is_caught() {
        // 大小与前 64KB 全同，只有尾部不同——必须算成两个包。
        let mut a_bytes = vec![1u8; 64 * 1024];
        a_bytes.extend(vec![2u8; 64 * 1024]);
        let mut b_bytes = vec![1u8; 64 * 1024];
        b_bytes.extend(vec![3u8; 64 * 1024]);

        let a = temp_file("tail_a", &a_bytes);
        let b = temp_file("tail_b", &b_bytes);
        assert_ne!(of(&a), of(&b));
        let _ = std::fs::remove_dir_all(a.parent().unwrap());
        let _ = std::fs::remove_dir_all(b.parent().unwrap());
    }

    #[test]
    fn short_file_uses_whole_content() {
        let a = temp_file("short_a", b"hello");
        let b = temp_file("short_b", b"hellp");
        assert_ne!(of(&a), of(&b));
        assert!(of(&a).is_some());
        let _ = std::fs::remove_dir_all(a.parent().unwrap());
        let _ = std::fs::remove_dir_all(b.parent().unwrap());
    }

    #[test]
    fn missing_file_is_none() {
        assert!(of(Path::new(r"Z:\no\such\archive.zip")).is_none());
    }
}
