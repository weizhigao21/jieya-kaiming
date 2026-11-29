//! 只测解码吞吐：把 7z 里所有数据读出来丢掉，不落盘。
//!
//! 用途：判断「把 7z 引擎从 7z.exe 换成纯 Rust」值不值得——省掉一次 17 GB
//! 落地是收益，LZMA2 解码变慢是代价，得先拿到两个数字。
//!
//! 用法：cargo run --release --example bench_7z -- <archive.7z> [password]

use std::io::Read;
use std::time::Instant;

use sevenz_rust2::{ArchiveReader, Error};

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("用法: bench_7z <archive.7z> [password]");
    let password = args.next().unwrap_or_default();

    let t = Instant::now();
    let mut reader = ArchiveReader::open(&path, password.as_str().into()).expect("打开 7z 失败");
    let mut total = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    reader
        .for_each_entries(|_entry, r| {
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n as u64,
                    Err(e) => return Err(Error::Io(e, "读取出错".into())),
                }
            }
            Ok(true)
        })
        .expect("解压失败");

    let secs = t.elapsed().as_secs_f64().max(0.001);
    println!(
        "解码 {:.1} MB，用时 {:.1} s，吞吐 {:.0} MB/s",
        total as f64 / 1048576.0,
        secs,
        total as f64 / 1048576.0 / secs
    );
}
