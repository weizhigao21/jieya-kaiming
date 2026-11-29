use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Mutex;

use crate::config::Config;
use crate::detect::{self, COMPOUND_ZIP_EXTS, NOT_ARCHIVE_EXTS, VIDEO_EXTS};
use crate::error::{Error, Result};
use crate::fastprobe;
use crate::fingerprint;
use crate::models::{Task, TaskStatus};
use crate::output::{self, OutputMode, OutputPlan};
use crate::password::{self, build_candidates};
use crate::probe;
use crate::rarprobe;
use crate::sevenzip::SevenZip;
use crate::store::TaskStore;
use crate::vault::Vault;
use crate::zip_crypto;

#[derive(Debug, Clone)]
pub enum Event {
    TaskStarted {
        task_id: u64,
        archive: PathBuf,
        depth: u32,
    },
    TaskInfo {
        task_id: u64,
        format: String,
        archive_size: u64,
        total_uncompressed: u64,
        file_count: usize,
        encrypted: bool,
        volumes: usize,
    },
    /// 阶段提示（算校验值、试第 N 个密码…）
    Phase {
        task_id: u64,
        message: String,
    },
    Progress {
        task_id: u64,
        percent: u8,
    },
    TaskDone {
        task_id: u64,
        archive: PathBuf,
        out_dir: PathBuf,
    },
    TaskSkipped {
        task_id: u64,
        archive: PathBuf,
        reason: String,
    },
    TaskFailed {
        task_id: u64,
        archive: PathBuf,
        reason: String,
    },
    NestedFound {
        task_id: u64,
        archive: PathBuf,
    },
    /// 解压后修正了乱码文件名（对应原版 name_repair 的 notice）
    NameRepaired {
        task_id: u64,
        count: usize,
        encoding: String,
        sample: Option<(String, String)>,
    },
    /// 非任务级告警（缺首卷、跳过的分卷组…）
    Warning {
        task_id: Option<u64>,
        message: String,
    },
}

#[derive(Debug, Default)]
pub struct RunReport {
    pub tasks: Vec<Task>,
    pub extracted: usize,
    pub failed: usize,
    pub skipped: usize,
    pub needs_password: usize,
    pub warnings: Vec<String>,
}

enum Attempt {
    Success { password: Option<String> },
    NeedsPassword { last_msg: String },
    Failed { msg: String },
    Cancelled,
}

pub struct Pipeline {
    pub cfg: Config,
    pub sz: SevenZip,
    pub vault: Option<Vault>,
    /// 任务历史（与密码库同一个 jieya.db，表结构同原版）。打开失败不影响解压。
    store: Option<Mutex<TaskStore>>,
    /// 是否跳过历史上已 DONE 的同路径任务（默认关：CLI 反复验证时不该被跳过）
    pub skip_done: bool,
    /// 顶层产物的目标父目录；None 表示解到压缩包旁边
    destination: Option<PathBuf>,
    /// 用户在界面上手动输入的密码（只对本次运行有效）
    manual_password: Option<String>,
}

impl Pipeline {
    pub fn new(cfg: Config) -> Self {
        let sz = SevenZip::new(
            cfg.sevenzip_path.clone(),
            cfg.list_timeout_secs,
            cfg.extract_timeout_secs,
        );
        let vault = Vault::open(&cfg.vault_path).ok();
        let store = TaskStore::open(&cfg.vault_path).ok().map(Mutex::new);
        Self {
            cfg,
            sz,
            vault,
            store,
            skip_done: false,
            destination: None,
            manual_password: None,
        }
    }

    pub fn with_sevenzip(cfg: Config, sz: SevenZip) -> Self {
        let vault = Vault::open(&cfg.vault_path).ok();
        let store = TaskStore::open(&cfg.vault_path).ok().map(Mutex::new);
        Self {
            cfg,
            sz,
            vault,
            store,
            skip_done: false,
            destination: None,
            manual_password: None,
        }
    }

    /// 指定顶层输出目录（右键「解压到指定目录」用）
    pub fn set_destination(&mut self, dest: Option<PathBuf>) {
        self.destination = dest.filter(|p| !p.as_os_str().is_empty());
    }

    /// 手动指定一个候选密码（界面输入，优先于密码库候选）
    pub fn set_password(&mut self, password: Option<String>) {
        self.manual_password = password.filter(|p| !p.is_empty());
    }

    fn persist_create(&self, task: &mut Task, source: &str) {
        let Some(store) = &self.store else {
            return;
        };
        let Ok(mut guard) = store.lock() else {
            return;
        };
        if let Err(e) = guard.create(task, source) {
            eprintln!("任务入库失败: {e}");
        }
    }

    fn persist_update(&self, task: &Task) {
        let Some(store) = &self.store else {
            return;
        };
        let Ok(mut guard) = store.lock() else {
            return;
        };
        if let Err(e) = guard.update(task) {
            eprintln!("任务状态写库失败: {e}");
        }
    }

    fn already_done(&self, path: &Path) -> bool {
        if !self.skip_done {
            return false;
        }
        let Some(store) = &self.store else {
            return false;
        };
        let Ok(guard) = store.lock() else {
            return false;
        };
        guard
            .find_done(&path.to_string_lossy())
            .ok()
            .flatten()
            .is_some()
    }

    /// BFS 递归解压：外层先解，产出的内层包入队，直到没有新包或到深度上限。
    pub fn run<F: Fn(Event)>(
        &self,
        inputs: &[PathBuf],
        mode: OutputMode,
        on_event: &F,
    ) -> Result<RunReport> {
        let mut report = RunReport::default();
        let mut queue: VecDeque<Task> = VecDeque::new();

        let inputs = self.collapse_volumes(self.collect(inputs), on_event, &mut report);
        for path in inputs {
            if probe::is_non_first_volume(&path) {
                continue;
            }
            if self.already_done(&path) {
                let mut skipped = Task::new(0, path, 0, None);
                skipped.status = TaskStatus::Skipped;
                skipped.error = Some("历史记录显示已解压完成".into());
                self.persist_create(&mut skipped, "");
                report.skipped += 1;
                report.tasks.push(skipped);
                continue;
            }
            let mut task = Task::new(0, path, 0, None);
            self.persist_create(&mut task, "");
            queue.push_back(task);
        }

        while let Some(mut task) = queue.pop_front() {
            task.status = TaskStatus::Probing;
            self.persist_update(&task);
            let t0 = std::time::Instant::now();
            on_event(Event::TaskStarted {
                task_id: task.id,
                archive: task.archive.clone(),
                depth: task.depth,
            });

            // 内层分卷可能被外层包解到了别的目录：先把同组卷放到首卷旁边，
            // 否则 7z 只看到孤零零的首卷，报「不可预料的档案文件末端」。
            let joined = self.join_sibling_volumes(&task, &report.tasks);

            let ext = actual_ext(&task.archive);
            let is_video = VIDEO_EXTS.contains(&ext.as_str());
            let is_non_archive = NOT_ARCHIVE_EXTS.contains(&ext.as_str());

            // 0a. 先直连探测：7z 自己能打开的（自解压 SFX `.part01.exe`、分卷首卷 `.exe`）
            //     就不要切片。切出来只剩孤零零的一卷，7z 反而报「不可预料的档案文件末端」，
            //     而且几个 G 的临时副本纯属白拷贝。
            let mut direct_info: Option<crate::models::ArchiveInfo> = None;
            if !is_video && !is_non_archive {
                if let Ok(info) = probe::probe(&self.sz, &task.archive) {
                    direct_info = Some(info);
                }
                if direct_info.is_some() {
                    // 直连可读：卷已经够 7z 自己处理，不需要动
                }
            }

            // 0b. 视频/SFX 里内嵌的压缩包（ZIP / 7z / RAR）：把 [start, end) 复制出来当真正的包，
            //     否则 7z 会对着 "mp4 头 + 包体 + 假尾部" 认错格式。
            let progress = |pct: u8| {
                on_event(Event::Phase {
                    task_id: task.id,
                    message: format!("正在跳过视频头，读取内嵌包… {pct}%"),
                })
            };
            let mut recovered: Option<crate::embedded::Recovered> = None;
            // 内嵌包的临时副本优先放在目标盘（跨盘时不会把几个 G 塞进 C 盘），
            // 用完即删；普通压缩包走不到这里，直接写目标目录。
            let temp_root = {
                let anchor = self
                    .destination
                    .as_deref()
                    .map(|p| p.to_path_buf())
                    .or_else(|| task.archive.parent().map(|p| p.to_path_buf()))
                    .unwrap_or_else(|| self.cfg.workdir.clone());
                output::staging_root(&self.cfg.workdir, &anchor)
            };
            let actual: PathBuf = if direct_info.is_some() {
                task.archive.clone()
            } else {
                match crate::embedded::prepare(
                    &task.archive,
                    &temp_root,
                    None,
                    Some(&progress),
                ) {
                    Ok(Some(r)) => {
                        let direct = r.is_direct();
                        let path = r.path().to_path_buf();
                        // 视图模式：包还躺在原文件里（`path` 就是那个 mp4），7z 认不出来，
                        // 探测结论直接拿中央目录回答，省掉一次十几个 G 的 7z 扫描。
                        let in_place = r.zip_view().is_some();
                        if let Some(bounds) = r.zip_view() {
                            direct_info =
                                Some(crate::embedded::zip_view_info(bounds, &task.archive));
                        }
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: if direct {
                                "已跳过视频头，直接解出内嵌包".into()
                            } else if in_place {
                                format!(
                                    "已识别视频内嵌 {}，原地解压（不复制包体）",
                                    r.format_label()
                                )
                            } else {
                                format!(
                                    "已识别视频内嵌 {}，正在按真实边界解压",
                                    r.format_label()
                                )
                            },
                        });
                        recovered = Some(r);
                        path
                    }
                    Ok(None) => task.archive.clone(),
                    Err(_) => task.archive.clone(),
                }
            };

            // 视频没有内嵌包、或选了图片/文档这类不可能是包的文件时，
            // 不再把它丢给 7z 整文件扫描：19 GB 的视频会扫很久，最后只回一堆 7z 噪声。
            if actual == task.archive
                && !detect::looks_like_archive(&actual)
                && (is_video || is_non_archive)
            {
                let reason = if is_video {
                    "这不是压缩包：视频中没有检测到内嵌压缩包（ZIP / 7z / RAR）".to_string()
                } else {
                    "这不是压缩包".to_string()
                };
                task.status = TaskStatus::Failed;
                task.error = Some(reason.clone());
                self.persist_update(&task);
                on_event(Event::TaskFailed {
                    task_id: task.id,
                    archive: task.archive.clone(),
                    reason,
                });
                report.failed += 1;
                report.tasks.push(task);
                continue;
            }

            // 1. 探测：拿到格式/大小/加密标记，供界面与 zip bomb 判定
            match direct_info.take().map(Ok).unwrap_or_else(|| probe::probe(&self.sz, &actual)) {
                Ok(info) => {
                    on_event(Event::TaskInfo {
                        task_id: task.id,
                        format: info.format_name.clone(),
                        archive_size: info.archive_size,
                        total_uncompressed: info.total_uncompressed,
                        file_count: info.file_count,
                        encrypted: info.flag_encrypted,
                        volumes: info.volume_count,
                    });
                    if let Some(reason) = probe::check_bomb(&info, &self.cfg) {
                        task.status = TaskStatus::Failed;
                        task.error = Some(reason.clone());
                        self.persist_update(&task);
                        on_event(Event::TaskFailed {
                            task_id: task.id,
                            archive: task.archive.clone(),
                            reason,
                        });
                        report.failed += 1;
                        report.tasks.push(task);
                        continue;
                    }
                    task.info = Some(info);
                }
                Err(e) => {
                    task.status = TaskStatus::Failed;
                    task.error = Some(e.to_string());
                    self.persist_update(&task);
                    on_event(Event::TaskFailed {
                        task_id: task.id,
                        archive: task.archive.clone(),
                        reason: e.to_string(),
                    });
                    report.failed += 1;
                    report.tasks.push(task);
                    continue;
                }
            }

            // 2. 落点决策
            trace_mark("probe 完成", &t0);
            let parent_out = task
                .parent_id
                .and_then(|pid| report.tasks.iter().find(|t| t.id == pid))
                .and_then(|t| t.out_dir.clone());
            let plan: OutputPlan = output::plan_output(
                &task.archive,
                task.depth,
                task.id,
                mode,
                &self.cfg.workdir,
                parent_out.as_deref(),
                self.cfg.overwrite_existing,
                self.destination.as_deref(),
            );

            // 3. 解压（空密码 + 候选密码）
            task.status = TaskStatus::Extracting;
            self.persist_update(&task);
            trace_mark("落点决策完成", &t0);
            let attempt = self.attempt_extract(
                &task,
                &actual,
                &plan.out_dir,
                recovered.as_ref().and_then(|r| r.zip_view()),
                on_event,
            );
            trace_mark("attempt 返回", &t0);

            match attempt {
                Attempt::Success { password } => {
                    task.status = TaskStatus::Done;
                    task.password = password;
                    task.out_dir = Some(plan.out_dir.clone());
                    task.final_dir = plan.final_dir.clone();
                    report.extracted += 1;

                    if plan.copy_back {
                        if let Some(final_dir) = &plan.final_dir {
                            deliver(&plan.out_dir, final_dir);
                            task.out_dir = Some(final_dir.clone());
                        }
                    }
                    trace_mark("deliver 完成", &t0);

                    let out_dir = task.out_dir.clone().unwrap_or(plan.out_dir.clone());

                    // 乱码文件名必须在产物交付/内层探测之前改回来：一旦按乱码名
                    // 交付出去，用户拿到的就是一堆认不出的文件。
                    let repair = crate::name_repair::repair_tree(
                        &out_dir,
                        Some(&actual),
                        200_000,
                    );
                    trace_mark("改名完成", &t0);
                    if repair.renamed > 0 {
                        on_event(Event::NameRepaired {
                            task_id: task.id,
                            count: repair.renamed,
                            encoding: repair.encoding.clone(),
                            sample: repair.samples.first().cloned(),
                        });
                    }

                    self.persist_update(&task);
                    on_event(Event::TaskDone {
                        task_id: task.id,
                        archive: task.archive.clone(),
                        out_dir: out_dir.clone(),
                    });

                    if task.depth < self.cfg.max_depth {
                        for nested in self.find_nested(&out_dir) {
                            on_event(Event::NestedFound {
                                task_id: task.id,
                                archive: nested.clone(),
                            });
                            let mut child =
                                Task::new(0, nested, task.depth + 1, Some(task.id));
                            self.persist_create(&mut child, "");
                            queue.push_back(child);
                        }
                    }

                    trace_mark("内层探测完成", &t0);

                    // 内层包是中间产物：解完就把本体删掉，只留内容。
                    // 内嵌 ZIP 是从视频里复制出来的临时副本，原视频绝不能删。
                    if task.depth > 0 && self.cfg.delete_intermediate && recovered.is_none() {
                        let _ = std::fs::remove_file(&task.archive);
                    }
                }
                Attempt::NeedsPassword { last_msg } => {
                    task.status = TaskStatus::NeedsPassword;
                    task.error = Some(if last_msg.is_empty() {
                        "需要密码（候选全部未命中）".into()
                    } else {
                        last_msg
                    });
                    report.needs_password += 1;
                    let reason = task.error.clone().unwrap_or_default();
                    self.persist_update(&task);
                    on_event(Event::TaskFailed {
                        task_id: task.id,
                        archive: task.archive.clone(),
                        reason,
                    });
                }
                Attempt::Failed { msg } => {
                    task.status = TaskStatus::Failed;
                    task.error = Some(msg.clone());
                    self.persist_update(&task);
                    on_event(Event::TaskFailed {
                        task_id: task.id,
                        archive: task.archive.clone(),
                        reason: msg,
                    });
                    report.failed += 1;
                }
                Attempt::Cancelled => {
                    task.status = TaskStatus::Failed;
                    task.error = Some("已取消".into());
                    self.persist_update(&task);
                    report.failed += 1;
                }
            }

            // 归并出来的链接是临时脚手架：解完立刻拆掉，不留垃圾
            for p in joined {
                let _ = std::fs::remove_file(&p);
            }

            report.tasks.push(task);
        }

        Ok(report)
    }

    /// 并行密码预筛：每个候选起一个 `7z t`，只测第一个条目。
    /// 共享游标 + 命中即停：谁先命中就置位，其余线程在下一个检查点退出。
    /// 返回 (命中密码, 已试数量, 进程启动/异常数)。
    fn probe_passwords_parallel(
        &self,
        archive: &Path,
        entry: &str,
        candidates: &[String],
        threads: usize,
    ) -> (Option<String>, usize, usize) {
        if candidates.is_empty() {
            return (None, 0, 0);
        }
        let threads = threads.clamp(1, 16).min(candidates.len());
        let cursor = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let found: Mutex<Option<String>> = Mutex::new(None);
        let tried = AtomicUsize::new(0);
        let errors = AtomicUsize::new(0);
        let sz = self.sz.clone();

        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| loop {
                    if stop.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let index = cursor.fetch_add(1, AtomicOrdering::Relaxed);
                    let Some(pwd) = candidates.get(index) else {
                        break;
                    };
                    match sz.test_entry(archive, entry, pwd) {
                        Ok((code, text)) => {
                            // 条目没匹配上时 7z 也返回 0，不能当成密码正确
                            if code == 0 && !text.contains("No files to process") {
                                tried.fetch_add(1, AtomicOrdering::Relaxed);
                                if let Ok(mut slot) = found.lock() {
                                    if slot.is_none() {
                                        *slot = Some(pwd.clone());
                                    }
                                }
                                stop.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                            tried.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                        Err(_) => {
                            errors.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                    }
                });
            }
        });

        (
            found.into_inner().unwrap_or(None),
            tried.load(AtomicOrdering::Relaxed),
            errors.load(AtomicOrdering::Relaxed),
        )
    }

    /// 目录加密包的候选预筛：每个候选只跑一次 `7z l -p<候选>`。
    ///
    /// 目录加密（RAR `-hp` 之类）时 `7z x` 会用每个候选真解一遍数据
    /// （0.2 s 级），而 `l` 只解密目录头（约 26 ms），是同一判定便宜一个数量级。
    /// 退出码 0 = 目录头解开了，即密码正确；其余都算错误。
    fn probe_by_listing(
        &self,
        archive: &Path,
        candidates: &[String],
        threads: usize,
    ) -> (Option<String>, usize, usize) {
        if candidates.is_empty() {
            return (None, 0, 0);
        }
        let threads = threads.clamp(1, 16).min(candidates.len());
        let cursor = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let found: Mutex<Option<String>> = Mutex::new(None);
        let tried = AtomicUsize::new(0);
        let errors = AtomicUsize::new(0);
        let sz = self.sz.clone();

        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| loop {
                    if stop.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let index = cursor.fetch_add(1, AtomicOrdering::Relaxed);
                    let Some(pwd) = candidates.get(index) else {
                        break;
                    };
                    match sz.list_raw(archive, pwd) {
                        Ok((0, _, _)) => {
                            tried.fetch_add(1, AtomicOrdering::Relaxed);
                            if let Ok(mut slot) = found.lock() {
                                if slot.is_none() {
                                    *slot = Some(pwd.clone());
                                }
                            }
                            stop.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                        Ok(_) => {
                            tried.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                        Err(_) => {
                            errors.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                    }
                });
            }
        });

        (
            found.into_inner().unwrap_or(None),
            tried.load(AtomicOrdering::Relaxed),
            errors.load(AtomicOrdering::Relaxed),
        )
    }

    /// 一次完整尝试：空密码 → 文件名/来源/密码库/字典候选。
    ///
    /// ZIP 先走两条快速路径：
    /// - **ZipCrypto 预筛**：只据此排除明显错误的候选，命中仍需真实解压验证；
    /// - **WinZip-AES 进程内解密**：2 字节校验值是权威判据，通过就直接解，
    ///   不再让 7z 浪费时间（它对非 ASCII 密码的 AES 路径是坏的）。
    fn attempt_extract<F: Fn(Event)>(
        &self,
        task: &Task,
        archive: &Path,
        out_dir: &Path,
        zip_view: Option<&crate::embedded::EmbeddedZip>,
        on_event: &F,
    ) -> Attempt {
        let file_name = task
            .archive
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let source = password::extract_source(&file_name);
        // 这个包以前用哪把钥匙开的？改名、搬家、重新下载都不影响。
        let t_fp = std::time::Instant::now();
        let fp = fingerprint::of(archive);
        let cached = fp.and_then(|f| self.cached_hit(f));
        trace_mark("包指纹", &t_fp);
        if std::env::var_os("JIEYA_TRACE").is_some() {
            eprintln!(
                "[trace] fp={fp:?} cached={cached:?} store_open={}",
                self.store.is_some()
            );
        }
        let vault_candidates = self
            .vault
            .as_ref()
            .and_then(|v| v.candidates_for(&source, self.cfg.max_password_attempts).ok())
            .unwrap_or_default();
        let candidates = build_candidates(&file_name, &source, &vault_candidates);

        // 避免与空密码或重复候选撞车。顺序即命中概率：
        // 空密码 → 这个包的历史答案 → 手动密码 → 文件名/来源/密码库/内置字典。
        let mut attempts: Vec<String> = vec![String::new()];
        if let Some(p) = &cached {
            if !p.is_empty() && !attempts.contains(p) {
                attempts.push(p.clone());
            }
        }
        if let Some(p) = &self.manual_password {
            if !attempts.contains(p) {
                attempts.push(p.clone());
            }
        }
        for c in &candidates {
            if !attempts.contains(c) {
                attempts.push(c.clone());
            }
        }
        let total = attempts.len().saturating_sub(1);

        // 内嵌 WinZip-AES：包还躺在原 mp4 里，所有偏移以 start 为基准。
        // 读 salt / 校验值只要几十字节，不必先把十几 G 的包体复制成 payload.zip。
        let aes_entries = match zip_view {
            Some(bounds) => crate::embedded::scan_aes(archive, bounds),
            None => zip_crypto::scan(archive),
        };
        // ZipCrypto 的 12 字节预筛只对「已经落成物理文件」的包有意义
        let filter = if zip_view.is_some() {
            None
        } else {
            zip_crypto::make_filter(archive)
        };
        let t_at = std::time::Instant::now();
        trace_mark("候选组装完成", &t_at);
        let mut last_msg = String::new();
        let mut skipped_by_filter = 0usize;
        let mut index = 0usize;

        let extract_pwd = |pwd: &str| -> Attempt {
            let task_id = task.id;
            let progress = |pct: u8| {
                on_event(Event::Progress {
                    task_id,
                    percent: pct,
                })
            };
            // 视图模式下 archive 是原视频文件，7z 从文件头读会看到 mp4 外壳，
            // 交给它只会解错东西，这里直接拒绝。
            if zip_view.is_some() {
                return Attempt::Failed {
                    msg: "内嵌包只能进程内解密，不能交给 7z（它看不到 mp4 前缀之后的数据）".into(),
                };
            }
            match self.sz.extract(archive, out_dir, pwd, Some(&progress), None) {
                Ok((code, text)) => {
                    trace_mark("7z 解压返回", &t_at);
                    let (ok, wrong_pw, msg) = probe::classify_extract(code, &text);
                    if ok {
                        self.record_hit(pwd, &source, fp);
                        return Attempt::Success {
                            password: if pwd.is_empty() {
                                None
                            } else {
                                Some(pwd.to_string())
                            },
                        };
                    }
                    cleanup(out_dir);
                    if wrong_pw {
                        Attempt::NeedsPassword {
                            last_msg: format!("预筛命中的密码整包校验失败：{msg}"),
                        }
                    } else {
                        Attempt::Failed { msg }
                    }
                }
                Err(e) => {
                    cleanup(out_dir);
                    Attempt::Failed {
                        msg: format!("解压失败：{e}"),
                    }
                }
            }
        };

        // 7z 专用快筛：纯 Rust 直接读第一个加密条目，不启动 7z 进程。
        // 只验证密码；命中后仍交给 7z 正式解压。
        let is_7z = task
            .info
            .as_ref()
            .map(|i| {
                i.format_name.eq_ignore_ascii_case("7z")
                    && (i.flag_encrypted || i.needs_password_for_listing)
            })
            .unwrap_or(false);
        if is_7z {
            let mut fast_ok = true;
            match fastprobe::verify(archive, "") {
                fastprobe::Probe::Match => {
                    on_event(Event::Phase {
                        task_id: task.id,
                        message: "Rust 快筛：空密码通过".into(),
                    });
                    return extract_pwd("");
                }
                fastprobe::Probe::Wrong => {}
                fastprobe::Probe::Unsupported(msg) => {
                    fast_ok = false;
                    on_event(Event::Phase {
                        task_id: task.id,
                        message: format!("Rust 快筛不支持（{msg}），回退 7z"),
                    });
                }
            }

            if fast_ok && attempts.len() > 1 {
                let candidates = &attempts[1..];
                let threads = probe_threads();
                on_event(Event::Phase {
                    task_id: task.id,
                    message: format!(
                        "Rust 7z 快筛：{} 个候选，{} 线程",
                        candidates.len(),
                        threads
                    ),
                });
                match fastprobe::probe_candidates(archive, candidates, threads) {
                    fastprobe::Batch::Found(pwd) => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: "Rust 快筛命中，开始整包解压".into(),
                        });
                        return extract_pwd(&pwd);
                    }
                    fastprobe::Batch::AllWrong(tried) => {
                        cleanup(out_dir);
                        return Attempt::NeedsPassword {
                            last_msg: format!("Rust 快筛试了 {tried} 个候选密码，均不正确"),
                        };
                    }
                    fastprobe::Batch::Unsupported(msg) => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: format!("Rust 快筛不支持（{msg}），回退 7z"),
                        });
                    }
                    fastprobe::Batch::Failed(msg) => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: format!("Rust 快筛失败（{msg}），回退 7z"),
                        });
                    }
                }
            }
        }

        // RAR 加密包：用进程内 unrar 解首个文件块判定密码，每个候选 5～10 ms。
        // 走 7z 的话每个候选要付 16～20 ms 的进程创建 + 杀软扫描，再叠一次包头重扫；
        // 28 个候选实测 470 ms，进程内只留 KDF + 首块 AES，成本能压到 1/10。
        // 只有 unrar 明确报 BadPassword 才判错，其它异常一律回退 7z 路径。
        let is_rar = task
            .info
            .as_ref()
            .map(|i| i.format_name.to_ascii_lowercase().contains("rar"))
            .unwrap_or(false)
            && task
                .info
                .as_ref()
                .map(|i| i.flag_encrypted || i.needs_password_for_listing)
                .unwrap_or(false);
        if is_rar && filter.is_none() && aes_entries.is_none() && attempts.len() > 1 {
            let mut fast_ok = true;
            // 目录加密的包：探测那一步已经用 `-p""` 列过目录并失败，等于空密码已经试过，
            // 这里再开一次包只是重复劳动。
            let empty_pw_known_wrong = task
                .info
                .as_ref()
                .map(|i| i.needs_password_for_listing)
                .unwrap_or(false);
            if empty_pw_known_wrong {
                // 跳过 verify("")
            } else {
                match rarprobe::verify(archive, "") {
                    rarprobe::Probe::Match => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: "RAR 进程内快筛：空密码通过".into(),
                        });
                        return extract_pwd("");
                    }
                    rarprobe::Probe::Wrong => {}
                    rarprobe::Probe::Unsupported(msg) => {
                        fast_ok = false;
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: format!("RAR 进程内快筛不支持（{msg}），回退 7z"),
                        });
                    }
                }
            }

            if fast_ok {
                let candidates = &attempts[1..];
                // 前 4 个串行（多数场景第 1～3 个就中），其余才并行；
                // unrar 有全局状态，并行只有约 2 倍，串行开头更划算。
                let threads = probe_threads();
                on_event(Event::Phase {
                    task_id: task.id,
                    message: format!(
                        "RAR 进程内快筛：{} 个候选（前 4 个串行，其余 {} 线程）",
                        candidates.len(),
                        threads
                    ),
                });
                match rarprobe::probe_candidates(archive, candidates, threads) {
                    rarprobe::Batch::Found(pwd) => {
                        trace_mark("候选快筛命中", &t_at);
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: "RAR 快筛命中，开始整包解压".into(),
                        });
                        return extract_pwd(&pwd);
                    }
                    rarprobe::Batch::AllWrong(tried) => {
                        cleanup(out_dir);
                        return Attempt::NeedsPassword {
                            last_msg: format!("RAR 快筛试了 {tried} 个候选密码，均不正确"),
                        };
                    }
                    rarprobe::Batch::Unsupported(msg) => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: format!("RAR 进程内快筛不支持（{msg}），回退 7z"),
                        });
                    }
                    rarprobe::Batch::Failed(msg) => {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: format!("RAR 进程内快筛失败（{msg}），回退 7z"),
                        });
                    }
                }
            }
        }

        // 目录加密（不给密码连目录都列不出来）的包：候选只跑 `7z l`。
        // 这类包拿不到条目表，以前会落到最后的串行整包解压（每个候选 0.2 s 级），
        // 30 个候选要 6～7 秒；`l` 只解密目录头（约 26 ms），命中即停后是 0.1 s 级。
        let header_encrypted = !is_7z
            && task
                .info
                .as_ref()
                .map(|i| i.needs_password_for_listing)
                .unwrap_or(false);
        if header_encrypted && filter.is_none() && aes_entries.is_none() && attempts.len() > 1 {
            let candidates = &attempts[1..];
            let threads = probe_threads();
            on_event(Event::Phase {
                task_id: task.id,
                message: format!(
                    "并行列目录试密码：{} 个候选，{} 线程",
                    candidates.len(),
                    threads
                ),
            });
            let (found, tried, errors) = self.probe_by_listing(archive, candidates, threads);
            if let Some(pwd) = found {
                on_event(Event::Phase {
                    task_id: task.id,
                    message: "候选密码命中（目录已解开），开始整包解压".into(),
                });
                return extract_pwd(&pwd);
            }
            if errors == 0 && tried > 0 {
                cleanup(out_dir);
                return Attempt::NeedsPassword {
                    last_msg: format!("并行列目录试了 {tried} 个候选密码，均不正确"),
                };
            }
        }

        // 非 ZIP 的加密包：先用 `7z t` 只测第一个条目，并行排除错误密码。
        // 7zAES 的 KDF 很贵，串行整包解一次 0.2~0.3s；`t` 单条目约 0.07~0.1s，
        // 多进程并行后候选密码的吞吐能翻几倍。
        let test_entry = task
            .info
            .as_ref()
            .filter(|i| i.flag_encrypted && !i.needs_password_for_listing)
            .and_then(|i| {
                i.entries
                    .iter()
                    .find(|e| e.encrypted && !e.is_dir && e.size > 0)
                    .map(|e| e.path.clone())
            });

        if filter.is_none() && aes_entries.is_none() {
            if let Some(entry) = test_entry.as_deref() {
                // 空密码仍要真实试一次
                if let Ok((0, text)) = self.sz.test_entry(archive, entry, "") {
                    if !text.contains("No files to process") {
                        return extract_pwd("");
                    }
                }

                if attempts.len() > 1 {
                    let candidates = &attempts[1..];
                    let threads = probe_threads();
                    on_event(Event::Phase {
                        task_id: task.id,
                        message: format!(
                            "并行试密码：{} 个候选，{} 线程",
                            candidates.len(),
                            threads
                        ),
                    });
                    let (found, tried, errors) =
                        self.probe_passwords_parallel(archive, entry, candidates, threads);
                    if let Some(pwd) = found {
                        on_event(Event::Phase {
                            task_id: task.id,
                            message: "候选密码命中，开始整包解压".into(),
                        });
                        return extract_pwd(&pwd);
                    }
                    if errors == 0 {
                        cleanup(out_dir);
                        return Attempt::NeedsPassword {
                            last_msg: format!("并行试了 {tried} 个候选密码，均不正确"),
                        };
                    }
                }
            }
        }

        while index < attempts.len() {
            let pwd = attempts[index].clone();
            index += 1;

            if let (Some(f), false) = (&filter, pwd.is_empty()) {
                // 空密码不用预筛，永远真实试一次
                let _ = f;
            }
            if !pwd.is_empty() {
                if let Some(f) = &filter {
                    if !f.may_match(&pwd) {
                        skipped_by_filter += 1;
                        continue;
                    }
                }
            }

            let task_id = task.id;
            let progress = |pct: u8| {
                on_event(Event::Progress {
                    task_id,
                    percent: pct,
                })
            };

            // AES 快速路径
            if let Some(entries) = &aes_entries {
                if zip_crypto::verify(entries, &pwd) {
                    on_event(Event::Phase {
                        task_id,
                        message: format!(
                            "AES 校验通过，进程内解密（{}）",
                            if pwd.is_empty() { "空密码" } else { "候选密码" }
                        ),
                    });

                    // 内层恰好是一条 7z：直接在解密流上解，不落中间包
                    if let Some(bounds) = zip_view {
                        if let Some(res) = crate::embedded::inline_sevenz(
                            archive,
                            bounds,
                            &pwd,
                            out_dir,
                            Some(&progress),
                        ) {
                            match res {
                                Ok(n) => {
                                    on_event(Event::Phase {
                                        task_id,
                                        message: format!(
                                            "内层 7z 直解完成，{n} 个文件（中间包未落地）"
                                        ),
                                    });
                                    self.record_hit(&pwd, &source, fp);
                                    return Attempt::Success {
                                        password: if pwd.is_empty() { None } else { Some(pwd) },
                                    };
                                }
                                Err(msg) => {
                                    cleanup(out_dir);
                                    return Attempt::Failed { msg };
                                }
                            }
                        }
                    }

                    match zip_crypto::extract(
                        archive,
                        out_dir,
                        &pwd,
                        entries,
                        Some(&progress),
                        None,
                    ) {
                        Ok(_) => {
                            self.record_hit(&pwd, &source, fp);
                            return Attempt::Success {
                                password: if pwd.is_empty() { None } else { Some(pwd) },
                            };
                        }
                        Err(zip_crypto::AesError::WrongPassword) => {
                            cleanup(out_dir);
                            last_msg = "密码不正确（AES 校验未通过）".into();
                            continue;
                        }
                        Err(zip_crypto::AesError::Cancelled) => {
                            cleanup(out_dir);
                            return Attempt::Cancelled;
                        }
                        Err(zip_crypto::AesError::Structure(msg)) => {
                            // 结构没吃透：回落 7z，让它再试一次
                            cleanup(out_dir);
                            on_event(Event::Phase {
                                task_id,
                                message: format!("AES 结构未完全识别，回落 7z（{msg}）"),
                            });
                        }
                        Err(e) => {
                            cleanup(out_dir);
                            last_msg = format!("AES 解压失败：{e}");
                            continue;
                        }
                    }
                } else {
                    // 校验值不对就是权威结论，不必再起 7z
                    cleanup(out_dir);
                    last_msg = "密码不正确（AES 校验未通过）".into();
                    continue;
                }
            }

            if !pwd.is_empty() && total > 0 {
                on_event(Event::Phase {
                    task_id,
                    message: format!(
                        "正在试候选密码 {}/{}：{}",
                        index.saturating_sub(1),
                        total,
                        mask_password(&pwd)
                    ),
                });
            }

            match self.sz.extract(archive, out_dir, &pwd, Some(&progress), None) {
                Ok((code, text)) => {
                    let (ok, wrong_pw, msg) = probe::classify_extract(code, &text);
                    if ok {
                        self.record_hit(&pwd, &source, fp);
                        return Attempt::Success {
                            password: if pwd.is_empty() { None } else { Some(pwd) },
                        };
                    }
                    if wrong_pw {
                        cleanup(out_dir);
                        last_msg = msg;
                        continue;
                    }
                    cleanup(out_dir);
                    return Attempt::Failed { msg };
                }
                Err(Error::Cancelled) => {
                    cleanup(out_dir);
                    return Attempt::Cancelled;
                }
                Err(e) => {
                    cleanup(out_dir);
                    return Attempt::Failed {
                        msg: e.to_string(),
                    };
                }
            }
        }

        if skipped_by_filter > 0 && last_msg.is_empty() {
            last_msg = format!("{skipped_by_filter} 个候选被快速预筛排除");
        }
        Attempt::NeedsPassword { last_msg }
    }

    /// 这个包的历史答案（没有记录就返回 `None`）。
    fn cached_hit(&self, fingerprint: i64) -> Option<String> {
        let store = self.store.as_ref()?;
        let guard = store.lock().ok()?;
        guard.hit_password(fingerprint)
    }

    fn record_hit(&self, password: &str, source: &str, fingerprint: Option<i64>) {
        if password.is_empty() {
            return;
        }
        if let Some(v) = &self.vault {
            let _ = v.record_success(password, source);
        }
        // 记住「这个包 → 这把密码」。密码库只按文件名认，改名就认不出；
        // 指纹认内容，搬到哪个目录、改成什么名字都是同一个包。
        if let (Some(fp), Some(store)) = (fingerprint, &self.store) {
            if let Ok(mut guard) = store.lock() {
                let _ = guard.remember_hit(fp, password);
            }
        }
    }

    fn collect(&self, inputs: &[PathBuf]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for input in inputs {
            if input.is_dir() {
                for f in crate::walk::iter_files(input) {
                    // 分卷的非首卷没有完整 magic（7z 只在首卷写头），靠扩展名先收进来，
                    // 交给 collapse_volumes 决定「只解首卷」还是「缺首卷告警」。
                    if detect::looks_like_archive(&f) || detect::volume_info(&f).is_some() {
                        out.push(f);
                    }
                }
            } else if input.is_file() {
                out.push(input.clone());
            }
        }
        out
    }

    /// 把分卷序列收敛成「只解首卷」，缺首卷的整组跳过并给出明确告警。
    ///
    /// 为什么必须做：`a.part1.rar` 与 `a.part2.rar` 后缀都是 `.rar`，扩展名
    /// 判定会让它们各成一个任务，而非首卷单独解必然失败——用户会看到一条
    /// 无法理解的 FAILED，还白跑一轮探测。缺首卷时也不能硬解：直接说清少了
    /// 什么，比塞一个注定失败的任务有用。
    fn collapse_volumes<F: Fn(Event)>(
        &self,
        files: Vec<PathBuf>,
        on_event: &F,
        report: &mut RunReport,
    ) -> Vec<PathBuf> {
        use std::collections::{HashMap, HashSet};

        let mut groups: HashMap<(PathBuf, String), Vec<(u32, PathBuf)>> = HashMap::new();
        for f in &files {
            if let Some((base, index)) = detect::volume_info(f) {
                let parent = f.parent().unwrap_or(Path::new("")).to_path_buf();
                groups
                    .entry((parent, base))
                    .or_default()
                    .push((index, f.clone()));
            }
        }
        if groups.is_empty() {
            return files;
        }

        let mut skip: HashSet<PathBuf> = HashSet::new();
        for ((parent, base), mut members) in groups {
            members.sort_by_key(|m| m.0);
            let first_index = members[0].0;
            if first_index != 1 {
                let msg = format!(
                    "检测到分卷但缺少首卷，已跳过：{}（现有最小分卷序号 {}，请补齐序号 1 的首卷）",
                    parent.join(&base).display(),
                    first_index
                );
                report.warnings.push(msg.clone());
                on_event(Event::Warning {
                    task_id: None,
                    message: msg,
                });
                for (_, p) in members {
                    skip.insert(p);
                }
            } else {
                // 只留首卷，其余卷由 7z 自行按同目录顺序读取
                for (_, p) in members.into_iter().skip(1) {
                    skip.insert(p);
                }
            }
        }
        files.into_iter().filter(|f| !skip.contains(f)).collect()
    }

    /// 内层分卷归并：BFS 解开外层后，把同组内层分卷放到首卷旁边供 7z 读取。
    ///
    /// 典型场景：外层包把 `a.7z.001/.002` 解到了不同子目录，或者逐卷交付到了
    /// 不同位置——7z 只认「首卷同目录下连续命名」的整组，缺卷就报错。
    /// 这里用硬链接（不行再复制），解完立刻删掉链接，不动用户文件本体。
    fn join_sibling_volumes(&self, task: &Task, tasks: &[Task]) -> Vec<PathBuf> {
        use std::collections::HashMap;

        if task.parent_id.is_none() {
            return Vec::new();
        }
        let Some((base, index)) = detect::volume_info(&task.archive) else {
            return Vec::new();
        };
        if index != 1 {
            return Vec::new();
        }

        // 每个任务所属的「源目录」：沿父链爬到顶层输入所在的目录。
        // 任务按 BFS 顺序入表，父任务一定先于子任务出现，所以一趟就能算完。
        let mut roots: HashMap<u64, PathBuf> = HashMap::new();
        for t in tasks {
            let root = match t.parent_id.and_then(|pid| roots.get(&pid)) {
                Some(parent_root) => parent_root.clone(),
                None => t
                    .archive
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf(),
            };
            roots.insert(t.id, root);
        }
        let source_root = match task.parent_id.and_then(|pid| roots.get(&pid)) {
            Some(parent_root) => parent_root.clone(),
            None => task
                .archive
                .parent()
                .unwrap_or(Path::new(""))
                .to_path_buf(),
        };

        // 收集同层、同源目录、已完成的兄弟任务产物里的同组分卷
        let mut candidates: HashMap<u32, Vec<PathBuf>> = HashMap::new();
        for other in tasks {
            if other.id == task.id
                || other.status != TaskStatus::Done
                || other.depth + 1 != task.depth
            {
                continue;
            }
            if roots.get(&other.id) != Some(&source_root) {
                continue;
            }
            let Some(out_dir) = &other.out_dir else { continue };
            for member in crate::walk::iter_files(out_dir) {
                if let Some((member_base, member_index)) = detect::volume_info(&member) {
                    if member_base == base && member_index != 1 {
                        candidates.entry(member_index).or_default().push(member);
                    }
                }
            }
        }

        let mut created = Vec::new();
        for (vol_index, paths) in candidates {
            if paths.len() != 1 {
                continue; // 同名组有歧义时不混用
            }
            let source = &paths[0];
            let target = task.archive.parent().unwrap_or(Path::new("")).join(
                source.file_name().unwrap_or_default(),
            );
            if source == &target || target.exists() {
                continue;
            }
            let linked = std::fs::hard_link(source, &target).is_ok();
            if !linked {
                if std::fs::copy(source, &target).is_err() {
                    continue;
                }
            }
            let _ = vol_index;
            created.push(target);
        }
        created
    }

    fn find_nested(&self, out_dir: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for path in crate::walk::iter_files(out_dir) {
            let ext = path
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
                .unwrap_or_default();
            if COMPOUND_ZIP_EXTS.contains(&ext.as_str()) {
                continue;
            }
            // 图片/音频/纯文本这类产物先按扩展名排掉，省掉一次 open + 魔数嗅探
            if NOT_ARCHIVE_EXTS.contains(&ext.as_str()) {
                continue;
            }
            // 产物里的视频就是内容本身，不再按「视频壳包」去检测外壳：
            // 外壳包几乎只出现在最外层输入，嵌套两层的情况极少；
            // 而几百个视频各读 4 MB 头 + 1 MB 尾，实测要多花一分多钟。
            if VIDEO_EXTS.contains(&ext.as_str()) {
                continue;
            }
            if probe::is_non_first_volume(&path) {
                continue;
            }
            // 只做魔数嗅探：`looks_like_archive` 对每个不认识的文件还会读
            // 4 MB 头 + 1 MB 尾去找「视频壳里的包」，七千个产物扫下来要 85 秒。
            // 视频扩展名在上面已经单独做过外壳判断，这里不必再来一遍。
            if !detect::sniff_format(&path).is_empty() {
                found.push(path);
            }
        }
        found
    }
}

fn cleanup(dir: &Path) {
    // 只清空本次尝试写出的目录：这是产物暂存区，不是用户原目录
    let _ = std::fs::remove_dir_all(dir);
}

/// 小写扩展名（含点），没有扩展名时返回空串
fn actual_ext(path: &Path) -> String {
    path.extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default()
}

fn mask_password(pwd: &str) -> String {
    let chars: Vec<char> = pwd.chars().collect();
    if chars.len() <= 2 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..2].iter().collect();
    format!("{head}{}", "*".repeat(chars.len() - 2))
}

fn trace_mark(msg: &str, t0: &std::time::Instant) {
    if std::env::var_os("JIEYA_TRACE").is_some() {
        eprintln!("[trace] {:>5} ms  {msg}", t0.elapsed().as_millis());
    }
}

/// 候选预筛线程数：KDF 是 CPU 密集型，超过物理核只会互相抢 CPU
fn probe_threads() -> usize {
    // 排障用：JIEYA_PROBE_THREADS 可以钉住线程数，便于对比 1/4/8/16 的吞吐
    if let Some(n) = std::env::var("JIEYA_PROBE_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        return n.clamp(1, 32);
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 16)
}

/// 同卷 rename，跨卷复制后删除源
fn deliver(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if output::same_volume(src, dst) {
        if std::fs::rename(src, dst).is_ok() {
            if let Some(parent) = src.parent() {
                let _ = std::fs::remove_dir_all(parent);
            }
            return;
        }
    }
    // 复制失败只记警告，不影响任务成功（警告汇总在后续阶段接入）
    if copy_tree(src, dst).is_ok() {
        let _ = std::fs::remove_dir_all(src);
    }
}

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else if from.is_file() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}
