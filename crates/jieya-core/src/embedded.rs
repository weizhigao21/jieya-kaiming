//! 定位视频/SFX 文件里的内嵌压缩包（ZIP / 7z / RAR），去掉前缀和干扰尾部后交给正常解压流程。
//!
//! 素材站常见的「.mp4 其实是 压缩包 + 视频壳」：包数据前面有一段视频头，
//! 后面被拼了 RAR 之类的假数据。直接扔给 7z 会认错，所以这里要反推真实边界，
//! 只复制 [start, end) 那一段出来解。
//!
//! 三种载体各有依据：
//! - **ZIP**：靠尾部的中央目录反推，普通包读尾部 1 MB 即可；
//! - **7z**：起始头里写着元数据头的偏移/长度，所以只要在开头找到 7z 起始头
//!   就能算出整包终点。7z 没有尾部目录，被视频头拼过的包 7z 自己认不出来；
//! - **RAR/RAR5**：没有尾部目录，端点是顺序解析出来的结束块。7z 读到结束块就停，
//!   后面拼的假数据只会多一条警告、不影响解压，所以这里只校验主头（CRC + 类型）
//!   确认「真的是包」，终点直接取文件尾。
//!
//! 7z/RAR 只在文件开头 4 MB 内找：外壳通常只有几百字节到几 MB，再往后就成了
//! 整文件扫描，19 GB 的视频不能这么读。

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const TAIL_SIZE: u64 = 1024 * 1024;
/// 找 7z / RAR 头时最多看开头这么多字节
const HEAD_SCAN: u64 = 4 * 1024 * 1024;
/// 7z 元数据头的尺寸上限：超过就当作不是包（正常包不会这么大）
const HEADER_MAX: u64 = 64 * 1024 * 1024;
/// 元数据头不超过这个尺寸时再做一次 CRC 复核，假头直接出局
const HEADER_VERIFY_MAX: u64 = 16 * 1024 * 1024;

const EOCD: [u8; 4] = [b'P', b'K', 0x05, 0x06];
const ZIP64_EOCD: [u8; 4] = [b'P', b'K', 0x06, 0x06];
const ZIP64_LOCATOR: [u8; 4] = [b'P', b'K', 0x06, 0x07];
const LOCAL: [u8; 4] = [b'P', b'K', 0x03, 0x04];
const SEVENZ: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const RAR4: [u8; 7] = [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x00];
const RAR5: [u8; 8] = [b'R', b'a', b'r', b'!', 0x1A, 0x07, 0x01, 0x00];

/// 外壳里藏的是哪种包。不同载体的边界推导方式不一样。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Zip,
    SevenZ,
    Rar,
    Rar5,
}

impl Kind {
    /// 与 `detect::sniff_format` 一致的短标签
    pub fn label(self) -> &'static str {
        match self {
            Kind::Zip => "zip",
            Kind::SevenZ => "7z",
            Kind::Rar => "rar",
            Kind::Rar5 => "rar5",
        }
    }

    /// 界面上展示的写法
    pub fn display(self) -> &'static str {
        match self {
            Kind::Zip => "ZIP",
            Kind::SevenZ => "7z",
            Kind::Rar => "RAR",
            Kind::Rar5 => "RAR5",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmbeddedZip {
    pub start: u64,
    pub end: u64,
    pub members: Vec<String>,
    pub kind: Kind,
    cd_abs: u64,
    cd_size: u64,
    count: u64,
    /// 中央目录里声明的解压后总字节数；7z/RAR 没有目录，填 0
    uncompressed: u64,
}

/// 这些格式本身就是正常压缩包，内部即便含 ZIP/7z 也不能当视频外壳剥离。
fn is_normal_archive(head: &[u8]) -> bool {
    head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) // 7z
        || head.starts_with(b"Rar!\x1a\x07") // rar / rar5
        || head.starts_with(&[0x1F, 0x8B]) // gzip
        || head.starts_with(&[0x1F, 0x9D]) // compress(.Z)
        || head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) // zstd
        || head.starts_with(b"BZh")
        || head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) // xz
        || head.starts_with(b"MSCF") // cab
        || head.starts_with(b"MSWIM") // wim
        || head.starts_with(b"!<arch>\n") // ar / deb
        || head.starts_with(&[0x60, 0xEA]) // arj
        || head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) // rpm
        || head.starts_with(b"xar!\x00") // xar
        || head.starts_with(b"SZDD") // mslz
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

struct Zip64Tail {
    record_pos: usize,
    count: u64,
    cd_size: u64,
    cd_offset: u64,
}

/// ZIP64 的 EOCD 紧跟在 locator 前面；被视频前缀拼接过的包，locator 里记的
/// 偏移会相对 ZIP 起点，不能直接拿去 seek，所以在尾部缓冲区里向前找记录。
fn find_zip64_tail(tail: &[u8], eocd_pos: usize) -> Option<Zip64Tail> {
    if eocd_pos < 20 || tail.get(eocd_pos - 20..eocd_pos - 16)? != ZIP64_LOCATOR {
        return None;
    }
    let locator_pos = eocd_pos - 20;
    let lower = locator_pos.saturating_sub(4096);
    for i in (lower..locator_pos).rev() {
        if tail.get(i..i + 4)? != ZIP64_EOCD {
            continue;
        }
        let record_size = u64_at(tail, i + 4)?;
        if record_size > 4096 || i + 12 + record_size as usize != locator_pos {
            continue;
        }
        let count = u64_at(tail, i + 32)?;
        let cd_size = u64_at(tail, i + 40)?;
        let cd_offset = u64_at(tail, i + 48)?;
        return Some(Zip64Tail {
            record_pos: i,
            count,
            cd_size,
            cd_offset,
        });
    }
    None
}

/// 在视频/SFX 里找内嵌压缩包；普通文件返回 None。
///
/// 先看开头有没有 7z / RAR 头（便宜，读 4 MB 就够），再退回 ZIP 的尾部目录扫描。
pub fn find_embedded_archive(path: &Path) -> Option<EmbeddedZip> {
    let size = std::fs::metadata(path).ok()?.len();
    if size < 22 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic).ok()?;
    if is_normal_archive(&magic) {
        return None;
    }

    let scan = size.min(HEAD_SCAN);
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut head = vec![0u8; scan as usize];
    f.read_exact(&mut head).ok()?;

    if let Some(z) = find_embedded_7z(&mut f, size, &head) {
        return Some(z);
    }
    if let Some(z) = find_embedded_rar(&head, size) {
        return Some(z);
    }
    zip_from_tail(&mut f, size)
}

fn le_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

fn find_forward(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// 视频壳 + 7z：起始头自带「元数据头偏移/长度」，据此能算出整包终点。
///
/// 排掉巧合命中靠三道闸：版本号、起始头 CRC（覆盖后 20 字节）、元数据头 CRC。
fn find_embedded_7z(f: &mut File, size: u64, head: &[u8]) -> Option<EmbeddedZip> {
    let mut at = 0usize;
    while let Some(rel) = find_forward(&head[at..], &SEVENZ) {
        let pos = at + rel;
        at = pos + 1;
        // 偏移 0 就是普通 7z，交给正常流程；外壳至少得有几个字节
        if pos < 8 {
            continue;
        }
        let Some(hdr) = head.get(pos..pos + 32) else {
            break;
        };
        // 7-Zip 主版本固定 0，次版本目前到 4/5，留点余量
        if hdr[6] != 0 || hdr[7] > 9 {
            continue;
        }
        let stored_crc = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if crc32fast::hash(&hdr[12..32]) != stored_crc {
            continue;
        }
        let nho = le_u64(hdr, 12);
        let nhs = le_u64(hdr, 20);
        let nhc = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
        if nhs == 0 || nhs > HEADER_MAX {
            continue;
        }
        let Some(end) = (pos as u64)
            .checked_add(32)
            .and_then(|v| v.checked_add(nho))
            .and_then(|v| v.checked_add(nhs))
        else {
            continue;
        };
        if end > size {
            continue;
        }
        let hdr_abs = pos as u64 + 32 + nho;
        if nhs <= HEADER_VERIFY_MAX {
            f.seek(SeekFrom::Start(hdr_abs)).ok()?;
            let mut meta = vec![0u8; nhs as usize];
            if f.read_exact(&mut meta).is_err() {
                continue;
            }
            if crc32fast::hash(&meta) != nhc {
                continue;
            }
        }
        return Some(EmbeddedZip {
            start: pos as u64,
            end,
            members: Vec::new(),
            kind: Kind::SevenZ,
            cd_abs: 0,
            cd_size: 0,
            count: 0,
            uncompressed: 0,
        });
    }
    None
}

/// RAR5 的可变长度整数（LEB128 风格）：每字节低 7 位是数据，最高位是继续标志。
fn rar5_vint(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *b.get(*p)?;
        *p += 1;
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// RAR4 主头：CRC(2)+类型0x73+标志(2)+长度13(2)+6 字节保留区，CRC 覆盖类型起到末尾。
fn rar4_main_ok(b: &[u8]) -> bool {
    if b.len() < 7 + 13 {
        return false;
    }
    let h = &b[7..7 + 13];
    if h[2] != 0x73 {
        return false;
    }
    let stored = u16::from_le_bytes([h[0], h[1]]) as u32;
    let size = u16::from_le_bytes([h[5], h[6]]) as usize;
    if size != 13 {
        return false;
    }
    (crc32fast::hash(&h[2..size]) & 0xFFFF) == stored
}

/// RAR5 主头：CRC32(4) + vint 头长 + vint 类型（1 = 主头）。
///
/// 只校验结构（类型 + 头长），不再强算 CRC：RAR5 的 CRC 覆盖范围在不同实现里
/// 有细微出入，一旦算错就成了「有真包但识别不出」；而 8 字节签名本身已经足够
/// 罕见，真伪交给后面 7z 的实际打开来判。
fn rar5_main_ok(b: &[u8]) -> bool {
    if b.len() < 8 + 6 {
        return false;
    }
    let mut p = 12usize;
    let Some(hsize) = rar5_vint(b, &mut p) else {
        return false;
    };
    let mut q = p;
    let Some(htype) = rar5_vint(b, &mut q) else {
        return false;
    };
    if htype != 1 || !(2..=4096).contains(&hsize) {
        return false;
    }
    (q as u64).saturating_add(hsize) <= b.len() as u64
}

/// 视频壳 + RAR / RAR5。没有尾部目录，端点交给 7z 顺序解析（它读到结束块就停，
/// 后面拼的假数据只多一条警告），所以这里只做「主头校验 + 起点定位」。
fn find_embedded_rar(head: &[u8], size: u64) -> Option<EmbeddedZip> {
    for (sig, kind) in [(RAR4.as_slice(), Kind::Rar), (RAR5.as_slice(), Kind::Rar5)] {
        let mut at = 0usize;
        while let Some(rel) = find_forward(&head[at..], sig) {
            let pos = at + rel;
            at = pos + 1;
            // 偏移 0 是普通 RAR，不需要切片
            if pos < 8 {
                continue;
            }
            let Some(rest) = head.get(pos..) else { break };
            let ok = match kind {
                Kind::Rar => rar4_main_ok(rest),
                Kind::Rar5 => rar5_main_ok(rest),
                _ => false,
            };
            if !ok {
                continue;
            }
            return Some(EmbeddedZip {
                start: pos as u64,
                end: size,
                members: Vec::new(),
                kind,
                cd_abs: 0,
                cd_size: 0,
                count: 0,
                uncompressed: 0,
            });
        }
    }
    None
}

/// 从尾部 EOCD 反推 ZIP 的真实起止；普通 ZIP 返回 None。
fn zip_from_tail(f: &mut File, size: u64) -> Option<EmbeddedZip> {
    let tail_start = size.saturating_sub(TAIL_SIZE);
    f.seek(SeekFrom::Start(tail_start)).ok()?;
    let mut tail = Vec::new();
    f.read_to_end(&mut tail).ok()?;

    let mut search_end = tail.len();
    for _ in 0..64 {
        let pos = rfind(&tail[..search_end], &EOCD)?;
        search_end = pos;
        if pos + 22 > tail.len() {
            continue;
        }
        let disk = u16_at(&tail, pos + 4)?;
        let cd_disk = u16_at(&tail, pos + 6)?;
        let count_disk = u16_at(&tail, pos + 8)?;
        let count16 = u16_at(&tail, pos + 10)?;
        let cd_size32 = u32_at(&tail, pos + 12)? as u64;
        let cd_offset32 = u32_at(&tail, pos + 16)? as u64;
        let comment = u16_at(&tail, pos + 20)? as u64;
        let end = tail_start + pos as u64 + 22 + comment;
        if disk != 0 || cd_disk != 0 || count_disk != count16 || end > size {
            continue;
        }
        let eocd_abs = tail_start + pos as u64;

        let needs_zip64 =
            cd_offset32 == u32::MAX as u64 || cd_size32 == u32::MAX as u64 || count16 == u16::MAX;
        let (count, cd_size, cd_offset, cd_abs) = if needs_zip64 {
            let Some(z) = find_zip64_tail(&tail, pos) else {
                continue;
            };
            let z_abs = tail_start + z.record_pos as u64;
            let Some(cd_abs) = z_abs.checked_sub(z.cd_size) else {
                continue;
            };
            (z.count, z.cd_size, z.cd_offset, cd_abs)
        } else {
            let Some(cd_abs) = eocd_abs.checked_sub(cd_size32) else {
                continue;
            };
            (count16 as u64, cd_size32, cd_offset32, cd_abs)
        };
        if cd_size > tail_start + pos as u64 || count > 1_000_000 || cd_size > 64 * 1024 * 1024 {
            continue;
        }
        let Some(start) = cd_abs.checked_sub(cd_offset) else {
            continue;
        };
        if start >= end {
            continue;
        }

        // 起点必须是本地头或空包 EOCD
        let mut probe = [0u8; 4];
        f.seek(SeekFrom::Start(start)).ok()?;
        f.read_exact(&mut probe).ok()?;
        if probe != LOCAL && probe != EOCD {
            continue;
        }

        // 校验中央目录能顺序读完，顺带收条目名与解压后总量
        let Some(found) = read_entries(f, cd_abs, count as usize, cd_size) else {
            continue;
        };
        let members: Vec<String> = found.iter().map(|e| e.name.clone()).collect();
        let uncompressed: u64 = found.iter().map(|e| e.usize).sum();
        if start > 0 || end < size {
            return Some(EmbeddedZip {
                start,
                end,
                members,
                kind: Kind::Zip,
                cd_abs,
                cd_size,
                count,
                uncompressed,
            });
        }
        return None; // 普通 ZIP 不需要复制
    }
    None
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .rev()
        .find(|&i| &haystack[i..i + needle.len()] == needle)
}

struct EntryRecord {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    csize: u64,
    usize: u64,
    local_offset: u64,
}

fn read_entries(f: &mut File, cd_abs: u64, count: usize, cd_size: u64) -> Option<Vec<EntryRecord>> {
    f.seek(SeekFrom::Start(cd_abs)).ok()?;
    let mut buf = vec![0u8; cd_size as usize];
    f.read_exact(&mut buf).ok()?;
    let mut pos = 0usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if u32_at(&buf, pos)? != 0x0201_4B50 {
            return None;
        }
        let flags = u16_at(&buf, pos + 8)?;
        let method = u16_at(&buf, pos + 10)?;
        let csize32 = u32_at(&buf, pos + 20)?;
        let usize32 = u32_at(&buf, pos + 24)?;
        let nlen = u16_at(&buf, pos + 28)? as usize;
        let xlen = u16_at(&buf, pos + 30)? as usize;
        let clen = u16_at(&buf, pos + 32)? as usize;
        let lho32 = u32_at(&buf, pos + 42)?;
        let raw = buf.get(pos + 46..pos + 46 + nlen)?;
        let extra = buf.get(pos + 46 + nlen..pos + 46 + nlen + xlen)?;

        let mut usize = usize32 as u64;
        let mut csize = csize32 as u64;
        let mut local_offset = lho32 as u64;
        let mut at = 0usize;
        while at + 4 <= extra.len() {
            let id = u16_at(extra, at)?;
            let len = u16_at(extra, at + 2)? as usize;
            let body = extra.get(at + 4..at + 4 + len)?;
            if id == 1 {
                let mut p = 0usize;
                if usize32 == u32::MAX {
                    usize = u64_at(body, p)?;
                    p += 8;
                }
                if csize32 == u32::MAX {
                    csize = u64_at(body, p)?;
                    p += 8;
                }
                if lho32 == u32::MAX {
                    local_offset = u64_at(body, p)?;
                }
            }
            at += 4 + len;
        }

        entries.push(EntryRecord {
            name: decode_name(raw, flags),
            flags,
            method,
            crc: u32_at(&buf, pos + 16)?,
            csize,
            usize,
            local_offset,
        });
        pos += 46 + nlen + xlen + clen;
    }
    Some(entries)
}

/// 把内嵌 ZIP 的条目表换算成「原文件绝对偏移」上的 WinZip-AES 条目。
///
/// 走这条路径就完全不用把十几 G 的包体复制出来：读 salt / 校验值只要几十字节，
/// 2 字节校验值就能否掉错密码，命中后 `zip_crypto::extract` 直接从原文件对应
/// 偏移流式解密。
///
/// 只接受「每条都是 AE-1/AE-2 加密、压缩方式是 store 或 deflate、本地头与
/// 中央目录对得上」的包；ZipCrypto、PKWARE 强加密以及任何对不上的情况一律
/// 返回 `None`，退回原来的整段复制 + 7z。
pub fn scan_aes(path: &Path, bounds: &EmbeddedZip) -> Option<Vec<crate::zip_crypto::AesEntry>> {
    let mut f = File::open(path).ok()?;
    let entries = read_entries(&mut f, bounds.cd_abs, bounds.count as usize, bounds.cd_size)?;
    let mut out = Vec::new();
    for e in entries.iter().filter(|e| !e.name.ends_with('/')) {
        if e.method != 99 || e.flags & 0x40 != 0 {
            return None;
        }
        let lho_abs = bounds.start.checked_add(e.local_offset)?;
        f.seek(SeekFrom::Start(lho_abs)).ok()?;
        let mut local = [0u8; 30];
        f.read_exact(&mut local).ok()?;
        if local[0..4] != LOCAL {
            return None;
        }
        let l_flags = u16_at(&local, 6)?;
        let l_method = u16_at(&local, 8)?;
        if l_flags != e.flags || l_method != e.method {
            return None;
        }
        let nlen = u16_at(&local, 26)? as usize;
        let xlen = u16_at(&local, 28)? as usize;
        let mut names = vec![0u8; nlen + xlen];
        f.read_exact(&mut names).ok()?;
        let fields = crate::zip_dir::extra_fields(&names[nlen..])?;
        if fields.contains_key(&0x0017) {
            return None; // PKWARE Strong Encryption
        }
        let aes = fields.get(&crate::zip_crypto::AES_EXTRA_TAG)?;
        if aes.len() < 7 || &aes[2..4] != b"AE" {
            return None;
        }
        let version = u16_at(aes, 0)?;
        if !(1..=2).contains(&version) {
            return None;
        }
        let key_size = match aes[4] {
            1 => 16,
            2 => 24,
            3 => 32,
            _ => return None,
        };
        let real_method = u16_at(aes, 5)?;
        if !matches!(real_method, 0 | 8) {
            return None;
        }
        let salt_size = key_size / 2;
        let overhead = (salt_size + 2 + crate::zip_crypto::AUTH_SIZE) as u64;
        if e.csize < overhead {
            return None;
        }
        let cipher_size = e.csize - overhead;
        let data_start = lho_abs + 30 + nlen as u64 + xlen as u64;

        f.seek(SeekFrom::Start(data_start)).ok()?;
        let mut head = vec![0u8; salt_size + 2];
        f.read_exact(&mut head).ok()?;
        f.seek(SeekFrom::Start(
            data_start + salt_size as u64 + 2 + cipher_size,
        ))
        .ok()?;
        let mut auth = vec![0u8; crate::zip_crypto::AUTH_SIZE];
        f.read_exact(&mut auth).ok()?;

        out.push(crate::zip_crypto::AesEntry {
            name: e.name.clone(),
            data_offset: data_start + salt_size as u64 + 2,
            cipher_size,
            file_size: e.usize,
            method: real_method,
            key_size,
            salt: head[..salt_size].to_vec(),
            verifier: head[salt_size..].to_vec(),
            auth_code: auth,
            crc: e.crc,
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// 内层只有一条 7z 时，直接在解密流上解压，不落十几 G 的中间包。
///
/// 视频壳里的 7z 通常是「外层 ZIP 一条 store 成员」，落地它只是为了让 7z.exe
/// 能拿到一个物理文件。这里改用 `AesMemberReader` 把这条成员的密文包装成
/// 可随机访问的只读文件，直接喂给纯 Rust 的 7z 解码器：省掉一次 17 GB 写盘
/// 和一次 17 GB 回读，也不用再留中间文件。
///
/// 返回 `None` 表示不适用（成员不是单个 7z、外层密码不对、内层密码不对），
/// 交回原有路径；`Some(Ok(n))` 是成功写出 n 个文件；`Some(Err)` 是确实解了但出错。
pub fn inline_sevenz(
    archive: &Path,
    bounds: &EmbeddedZip,
    password: &str,
    dest: &Path,
    on_progress: Option<&dyn Fn(u8)>,
) -> Option<Result<usize, String>> {
    if bounds.members.len() != 1 || !bounds.members[0].to_ascii_lowercase().ends_with(".7z") {
        return None;
    }
    let entries = scan_aes(archive, bounds)?;
    let entry = entries.first()?;
    let reader = crate::zip_crypto::AesMemberReader::open(archive, entry, password)?;
    let mut ar = sevenz_rust2::ArchiveReader::new(reader, password.into()).ok()?;

    // 和落地路径保持一致：内层 7z 的内容解到同名目录（Destiny.7z → Destiny/）
    let stem = bounds.members[0]
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("inner")
        .trim_end_matches(".7z")
        .trim_end_matches(".7Z");
    let dest = &dest.join(if stem.is_empty() { "inner" } else { stem });

    let total = entry.file_size.max(1);
    let mut written = 0usize;
    let mut done = 0u64;
    let mut last = 255u8;
    let res = ar.for_each_entries(|ent, r| {
        let Some(target) = crate::zip_crypto::safe_target(dest, ent.name()) else {
            return Ok(true);
        };
        if ent.is_directory() {
            let _ = std::fs::create_dir_all(&target);
            return Ok(true);
        }
        if let Some(p) = target.parent() {
            std::fs::create_dir_all(p).map_err(sevenz_rust2::Error::from)?;
        }
        let mut f = std::fs::File::create(&target).map_err(sevenz_rust2::Error::from)?;
        let n = std::io::copy(r, &mut f).map_err(sevenz_rust2::Error::from)?;
        done += n;
        written += 1;
        if let Some(cb) = on_progress {
            let pct = ((done.min(total) * 100) / total) as u8;
            if pct != last {
                last = pct;
                cb(pct);
            }
        }
        Ok(true)
    });
    match res {
        Ok(()) => Some(Ok(written)),
        // 密码不对：交回原有路径，让候选循环继续（最后会落地让子任务试）
        Err(sevenz_rust2::Error::MaybeBadPassword(_))
        | Err(sevenz_rust2::Error::ChecksumVerificationFailed)
        | Err(sevenz_rust2::Error::PasswordRequired) => None,
        Err(e) => Some(Err(format!("内层 7z 解压失败：{e}"))),
    }
}

fn decode_name(raw: &[u8], flags: u16) -> String {
    if flags & 0x800 != 0 {
        if let Ok(s) = std::str::from_utf8(raw) {
            return s.to_string();
        }
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (cow, _, had) = encoding_rs::GBK.decode(raw);
    if !had {
        cow.into_owned()
    } else {
        raw.iter().map(|b| *b as char).collect()
    }
}

/// 单条归档类条目才值得直接解出来，避免为了一个 txt 再走一遍 7z。
fn is_inner_archive_name(name: &str) -> bool {
    Path::new(name)
        .extension()
        .map(|e| {
            matches!(
                e.to_string_lossy().to_ascii_lowercase().as_str(),
                "7z" | "zip"
                    | "rar"
                    | "tar"
                    | "gz"
                    | "tgz"
                    | "bz2"
                    | "xz"
                    | "cab"
                    | "iso"
                    | "wim"
                    | "001"
            )
        })
        .unwrap_or(false)
}

fn safe_entry_name(name: &str) -> Option<String> {
    let base = Path::new(name).file_name()?.to_string_lossy().to_string();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    Some(
        base.chars()
            .map(|c| {
                if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                    '_'
                } else {
                    c
                }
            })
            .collect(),
    )
}

/// 直接把内嵌 ZIP 里唯一的内层压缩包解出来，跳过前面的视频壳。
/// 7z 不能从文件中间开始读，所以至少要把内层包落成一个临时文件；
/// 但不再复制外层那整段 ZIP（本例可省掉约 18 GB 的中间副本）。
fn try_extract_single(
    path: &Path,
    bounds: &EmbeddedZip,
    dir: &Path,
    should_cancel: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u8)>,
) -> Option<PathBuf> {
    let mut f = File::open(path).ok()?;
    let entries = read_entries(&mut f, bounds.cd_abs, bounds.count as usize, bounds.cd_size)?;
    if entries.len() != 1 {
        return None;
    }
    let entry = &entries[0];
    if entry.name.ends_with('/') || !is_inner_archive_name(&entry.name) {
        return None;
    }
    if entry.method != 0 && entry.method != 8 {
        return None;
    }

    let lho_abs = bounds.start.checked_add(entry.local_offset)?;
    f.seek(SeekFrom::Start(lho_abs)).ok()?;
    let mut local = [0u8; 30];
    f.read_exact(&mut local).ok()?;
    if local[0..4] != LOCAL {
        return None;
    }
    let local_flags = u16_at(&local, 6)?;
    let local_method = u16_at(&local, 8)?;
    if local_flags & 1 != 0 || local_method != entry.method {
        return None; // 加密或本地头与目录不一致，交给 7z 走密码流程
    }
    let nlen = u16_at(&local, 26)? as u64;
    let xlen = u16_at(&local, 28)? as u64;
    let data_start = lho_abs.checked_add(30 + nlen + xlen)?;
    if data_start.checked_add(entry.csize)? > bounds.end {
        return None;
    }

    let name = safe_entry_name(&entry.name)?;
    let output_path = dir.join(name);
    let total = if entry.method == 8 {
        entry.usize
    } else {
        entry.csize
    };
    if total == 0 {
        return None;
    }

    let result = (|| -> std::io::Result<()> {
        let mut source = File::open(path)?;
        source.seek(SeekFrom::Start(data_start))?;
        let mut output =
            std::io::BufWriter::with_capacity(8 * 1024 * 1024, File::create(&output_path)?);
        let mut copied = 0u64;
        let mut buf = vec![0u8; 8 * 1024 * 1024];
        if let Some(cb) = on_progress {
            cb(0);
        }
        let mut reader: Box<dyn Read> = if entry.method == 8 {
            Box::new(flate2::read::DeflateDecoder::new(source.take(entry.csize)))
        } else {
            Box::new(source.take(entry.csize))
        };
        loop {
            if let Some(cancel) = should_cancel {
                if cancel() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled",
                    ));
                }
            }
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            copied += n as u64;
            if let Some(cb) = on_progress {
                cb((copied * 100 / total).min(100) as u8);
            }
        }
        output.flush()?;
        if copied != total {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "内嵌条目的长度与目录不一致",
            ));
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&output_path);
        return None;
    }
    Some(output_path)
}

/// 恢复出来的临时包：Drop 时删掉整个临时目录。
pub struct Recovered {
    dir: PathBuf,
    path: PathBuf,
    direct: bool,
    kind: Kind,
    /// WinZip-AES 的整体视图：`path` 就是原文件，不落任何副本
    zip: Option<EmbeddedZip>,
}

impl Recovered {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// true 表示已跳过视频壳、直接解出内层包；false 表示整段包的临时副本。
    pub fn is_direct(&self) -> bool {
        self.direct
    }

    /// 有值表示「包还在原文件里」：解压时所有读操作都要加上 `start` 作为基准偏移，
    /// 不能当普通文件扔给 7z。
    pub fn zip_view(&self) -> Option<&EmbeddedZip> {
        self.zip.as_ref()
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// 界面提示用：ZIP / 7z
    pub fn format_label(&self) -> &'static str {
        self.kind.display()
    }
}

/// 视图模式的探测结论：不跑 7z，直接拿中央目录里的数字回答。
pub fn zip_view_info(bounds: &EmbeddedZip, path: &Path) -> crate::models::ArchiveInfo {
    crate::models::ArchiveInfo {
        path: path.to_path_buf(),
        format_name: "zip".to_string(),
        dir_count: 0,
        file_count: bounds.members.len(),
        total_uncompressed: bounds.uncompressed,
        archive_size: bounds.end - bounds.start,
        volume_count: 1,
        flag_encrypted: true,
        needs_password_for_listing: false,
        entries: Vec::new(),
    }
}

impl Drop for Recovered {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 有内嵌压缩包就恢复到 workdir 下的临时目录并返回；普通文件返回 Ok(None)。
/// ZIP 的单条内层包直接解出，只有多条目/加密包才复制整段；7z 一律复制整段
/// （它没有尾部目录，切片就是最省事的做法）。
pub fn prepare(
    path: &Path,
    workdir: &Path,
    should_cancel: Option<&dyn Fn() -> bool>,
    on_progress: Option<&dyn Fn(u8)>,
) -> crate::Result<Option<Recovered>> {
    let Some(bounds) = find_embedded_archive(path) else {
        return Ok(None);
    };
    std::fs::create_dir_all(workdir)?;
    // 用进程号 + 纳秒做唯一名，不引 rand
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = workdir.join(format!("embedded_zip_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&dir)?;

    // 单条内层包：直接解出内层包，跳过前面的视频壳；多条目或加密包再走整段复制。
    // 只有 ZIP 支持这条捷径，7z 的压缩流得整体交给 7z。
    if bounds.kind == Kind::Zip {
        if let Some(direct) = try_extract_single(path, &bounds, &dir, should_cancel, on_progress) {
            return Ok(Some(Recovered {
                dir,
                path: direct,
                direct: true,
                kind: bounds.kind,
                zip: None,
            }));
        }
        // WinZip-AES：密码校验只要读 salt + 2 字节校验值，解压也能直接从原文件
        // 对应偏移流式读，整段复制纯属白搬十几 G。包留在原地，只带出边界。
        if scan_aes(path, &bounds).is_some() {
            return Ok(Some(Recovered {
                dir,
                path: path.to_path_buf(),
                direct: false,
                kind: bounds.kind,
                zip: Some(bounds),
            }));
        }
    }
    if let Some(cancel) = should_cancel {
        if cancel() {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(crate::Error::Cancelled);
        }
    }

    let recovered = dir.join(match bounds.kind {
        Kind::Zip => "payload.zip",
        Kind::SevenZ => "payload.7z",
        Kind::Rar | Kind::Rar5 => "payload.rar",
    });

    let total = bounds.end - bounds.start;
    let mut copied = 0u64;
    if let Some(cb) = on_progress {
        cb(0);
    }
    let mut source = File::open(path)?;
    let mut output = std::io::BufWriter::new(File::create(&recovered)?);
    source.seek(SeekFrom::Start(bounds.start))?;
    while copied < total {
        if let Some(cancel) = should_cancel {
            if cancel() {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(crate::Error::Cancelled);
            }
        }
        let want = (8 * 1024 * 1024).min(total - copied) as usize;
        let mut block = vec![0u8; want];
        source.read_exact(&mut block).map_err(|_| {
            crate::Error::Other(format!(
                "读取内嵌 {} 时文件提前结束，源文件可能正在被修改",
                bounds.kind.display()
            ))
        })?;
        output.write_all(&block)?;
        copied += want as u64;
        if let Some(cb) = on_progress {
            cb((copied * 100 / total) as u8);
        }
    }
    output.flush()?;
    Ok(Some(Recovered {
        dir,
        path: recovered,
        direct: false,
        kind: bounds.kind,
        zip: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "jieya_embedded_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64 % 1_000_000_000)
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 手写一个最小 ZIP（store 方式），返回字节
    fn zip_bytes(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let crc = crc32fast::hash(payload);
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name);
        local.extend_from_slice(payload);

        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);

        let mut out = local;
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd_disk
        out.extend_from_slice(&1u16.to_le_bytes()); // count_disk
        out.extend_from_slice(&1u16.to_le_bytes()); // count
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn plain_zip_is_not_embedded() {
        let dir = temp_dir("plain");
        let p = dir.join("plain.zip");
        std::fs::write(&p, zip_bytes(b"a.txt", b"hi")).unwrap();
        assert!(find_embedded_archive(&p).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefixed_zip_with_junk_tail_is_found_and_recovered() {
        let dir = temp_dir("prefixed");
        let p = dir.join("video.mp4");
        let body = zip_bytes(b"secret.txt", b"payload");
        let mut data = vec![0u8; 4096]; // 假的视频头
        data[..4].copy_from_slice(b"\x00\x00\x00\x18");
        let start = data.len() as u64;
        data.extend_from_slice(&body);
        let end = data.len() as u64;
        data.extend_from_slice(b"Rar!\x1a\x07\x00fake tail"); // 干扰尾部
        std::fs::write(&p, &data).unwrap();

        let found = find_embedded_archive(&p).expect("应当识别出内嵌 ZIP");
        assert_eq!(found.start, start);
        assert_eq!(found.end, end);
        assert_eq!(found.members, vec!["secret.txt".to_string()]);

        let work = dir.join("work");
        let rec = prepare(&p, &work, None, None).unwrap().expect("应当恢复");
        let copied = std::fs::read(rec.path()).unwrap();
        assert_eq!(copied, body);
        drop(rec);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_archive_magic_is_skipped() {
        let dir = temp_dir("7z");
        let p = dir.join("a.7z");
        std::fs::write(&p, [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 0]).unwrap();
        assert!(find_embedded_archive(&p).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 视频前缀 + ZIP64 包：EOCD 的 32 位字段全是 0xFF，必须靠 ZIP64 记录反推起点。
    fn zip64_with_prefix(name: &[u8], payload: &[u8], prefix: usize) -> Vec<u8> {
        let standard = zip_bytes(name, payload);
        let body = &standard[..standard.len() - 22]; // local + central，去掉普通 EOCD
        let local_len = 30 + name.len() + payload.len();
        let cd_len = body.len() - local_len;

        let mut out = vec![0u8; prefix];
        out.extend_from_slice(body);
        let zip64_record = out.len();

        out.extend_from_slice(&[0x50, 0x4B, 0x06, 0x06]);
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&(cd_len as u64).to_le_bytes());
        out.extend_from_slice(&(local_len as u64).to_le_bytes());

        // ZIP64 EOCD locator，偏移相对 ZIP 起点
        out.extend_from_slice(&[0x50, 0x4B, 0x06, 0x07]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((zip64_record - prefix) as u64).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        // 普通 EOCD，32 位字段用 0xFFFF/0xFFFFFFFF 占位
        out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        out.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip64_embedded_zip_is_found() {
        let dir = temp_dir("zip64");
        let p = dir.join("video.mp4");
        let data = zip64_with_prefix(b"secret.txt", b"payload", 4096);
        std::fs::write(&p, &data).unwrap();

        let found = find_embedded_archive(&p).expect("应当识别出 ZIP64 内嵌 ZIP");
        assert_eq!(found.start, 4096);
        assert_eq!(found.end, data.len() as u64);
        assert_eq!(found.members, vec!["secret.txt".to_string()]);

        let work = temp_dir("zip64_work");
        let rec = prepare(&p, &work, None, None)
            .unwrap()
            .expect("ZIP64 内嵌 ZIP 应当能切出来");
        assert_eq!(std::fs::read(rec.path()).unwrap(), data[4096..].to_vec());
        drop(rec);
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_inner_archive_is_extracted_directly() {
        let dir = temp_dir("inner_direct");
        let p = dir.join("video.mp4");
        let payload = b"fake-7z-bytes";
        let data = zip64_with_prefix(b"inner.7z", payload, 8192);
        std::fs::write(&p, &data).unwrap();

        let work = temp_dir("inner_direct_work");
        let rec = prepare(&p, &work, None, None)
            .unwrap()
            .expect("单条内层包应当直接解出来");
        assert_eq!(rec.path().file_name().unwrap(), "inner.7z");
        assert_eq!(std::fs::read(rec.path()).unwrap(), payload.to_vec());
        assert!(!rec.path().parent().unwrap().join("payload.zip").exists());
        drop(rec);
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 拼一个「视频头 + 7z 起始头 + 元数据头」的最小包（元数据头紧跟起始头）
    fn sevenz_with_prefix(meta: &[u8], prefix: usize) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0u64.to_le_bytes()); // NextHeaderOffset
        body.extend_from_slice(&(meta.len() as u64).to_le_bytes()); // NextHeaderSize
        body.extend_from_slice(&crc32fast::hash(meta).to_le_bytes()); // NextHeaderCRC
        let start_crc = crc32fast::hash(&body);

        let mut sh = Vec::new();
        sh.extend_from_slice(&SEVENZ);
        sh.extend_from_slice(&[0x00, 0x04]); // 版本 0.4
        sh.extend_from_slice(&start_crc.to_le_bytes());
        sh.extend_from_slice(&body);
        assert_eq!(sh.len(), 32);

        let mut out = vec![0u8; prefix];
        out.extend_from_slice(&sh);
        out.extend_from_slice(meta);
        out
    }

    #[test]
    fn embedded_7z_after_video_head_is_found() {
        let dir = temp_dir("sevenz");
        let p = dir.join("video.mp4");
        let meta = vec![0x17u8; 52];
        let mut data = sevenz_with_prefix(&meta, 36);
        let end = data.len() as u64;
        data.extend_from_slice(b"Rar!\x1a\x07\x00fake tail"); // 干扰尾部
        std::fs::write(&p, &data).unwrap();

        let found = find_embedded_archive(&p).expect("应当识别出内嵌 7z");
        assert_eq!(found.kind, Kind::SevenZ);
        assert_eq!(found.start, 36);
        assert_eq!(found.end, end);
        assert!(found.members.is_empty());

        let work = temp_dir("sevenz_work");
        let rec = prepare(&p, &work, None, None).unwrap().expect("应当恢复");
        assert_eq!(rec.path().file_name().unwrap(), "payload.7z");
        assert_eq!(rec.format_label(), "7z");
        assert_eq!(
            std::fs::read(rec.path()).unwrap(),
            data[36..end as usize].to_vec()
        );
        drop(rec);
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bare_7z_is_not_treated_as_embedded() {
        let dir = temp_dir("sevenz_bare");
        let p = dir.join("a.7z");
        std::fs::write(&p, sevenz_with_prefix(&[0x17u8; 52], 0)).unwrap();
        assert!(find_embedded_archive(&p).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn crc16(b: &[u8]) -> u16 {
        (crc32fast::hash(b) & 0xFFFF) as u16
    }

    /// 最小 RAR4（store 方式一条文件），结构与 7-Zip 实测可读的一致
    fn rar4_bytes(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&RAR4);

        let mut main_body = vec![0x73u8, 0x00, 0x00, 0x0D, 0x00];
        main_body.extend_from_slice(&[0u8; 6]);
        out.extend_from_slice(&crc16(&main_body).to_le_bytes());
        out.extend_from_slice(&main_body);

        let mut body = vec![0x74u8, 0x00, 0x00];
        body.extend_from_slice(&((32 + name.len()) as u16).to_le_bytes()); // HEAD_SIZE
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // PACK_SIZE
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // UNP_SIZE
        body.push(0x02); // HOST_OS = Windows
        body.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // FTIME
        body.push(0x14); // UNP_VER 2.0
        body.push(0x30); // METHOD = store
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&0x20u32.to_le_bytes()); // ATTR
        body.extend_from_slice(name);
        out.extend_from_slice(&crc16(&body).to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(payload);

        let end_body = [0x7Bu8, 0x00, 0x40, 0x07, 0x00];
        out.extend_from_slice(&crc16(&end_body).to_le_bytes());
        out.extend_from_slice(&end_body);
        out
    }

    fn rar5_vint(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = value;
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                out.push(byte | 0x80);
            } else {
                out.push(byte);
                return out;
            }
        }
    }

    /// 最小 RAR5（只有主头 + 结束块）：主头 CRC 覆盖「头长字段 + 头体」
    fn rar5_bytes() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&RAR5);
        for (htype, fields) in [(1u64, vec![0u64, 0]), (5, vec![0])] {
            let mut body = rar5_vint(htype);
            for f in fields {
                body.extend_from_slice(&rar5_vint(f));
            }
            let size_field = rar5_vint(body.len() as u64);
            let mut covered = size_field.clone();
            covered.extend_from_slice(&body);
            out.extend_from_slice(&crc32fast::hash(&covered).to_le_bytes());
            out.extend_from_slice(&size_field);
            out.extend_from_slice(&body);
        }
        out
    }

    #[test]
    fn embedded_rar_after_video_head_is_found() {
        let dir = temp_dir("rar_shell");
        let p = dir.join("video.mp4");
        let rar = rar4_bytes(b"hello.txt", b"rar payload");
        let mut data = vec![0u8; 4096];
        data[..4].copy_from_slice(b"\x00\x00\x00\x18"); // 假 mp4 头
        let start = data.len() as u64;
        data.extend_from_slice(&rar);
        data.extend_from_slice(b"Rar!\x1a\x07\x00fake tail"); // 干扰尾部
        std::fs::write(&p, &data).unwrap();

        let found = find_embedded_archive(&p).expect("应当识别出内嵌 RAR");
        assert_eq!(found.kind, Kind::Rar);
        assert_eq!(found.start, start);
        // RAR 没有尾部目录：终点取文件尾，尾部假数据交给 7z 忽略
        assert_eq!(found.end, data.len() as u64);

        let work = temp_dir("rar_shell_work");
        let rec = prepare(&p, &work, None, None).unwrap().expect("应当恢复");
        assert_eq!(rec.path().file_name().unwrap(), "payload.rar");
        assert_eq!(rec.format_label(), "RAR");
        let copied = std::fs::read(rec.path()).unwrap();
        assert!(copied.starts_with(&RAR4));
        drop(rec);
        let _ = std::fs::remove_dir_all(&work);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_rar5_after_video_head_is_found() {
        let dir = temp_dir("rar5_shell");
        let p = dir.join("video.mp4");
        let rar = rar5_bytes();
        let mut data = vec![0u8; 512];
        let start = data.len() as u64;
        data.extend_from_slice(&rar);
        std::fs::write(&p, &data).unwrap();

        let found = find_embedded_archive(&p).expect("应当识别出内嵌 RAR5");
        assert_eq!(found.kind, Kind::Rar5);
        assert_eq!(found.start, start);
        assert_eq!(found.end, data.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bare_rar_is_not_treated_as_embedded() {
        let dir = temp_dir("rar_bare");
        for (name, bytes) in [
            ("a.rar", rar4_bytes(b"hello.txt", b"payload")),
            ("b.rar", rar5_bytes()),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            assert!(find_embedded_archive(&p).is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
