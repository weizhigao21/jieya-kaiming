//! Tauri v2 外壳：窗口 + IPC 命令，引擎全部来自 jieya-core。
//!
//! 体积取向：前端是纯静态 HTML/CSS/JS（不引 npm 工程），界面依赖系统 WebView2。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jieya_core::{cleanup, name_repair, Config, Event, Pipeline, SevenZip, TaskStore, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::ipc::Channel;
use tauri::{Emitter, Manager, State};

struct AppState {
    cfg: Mutex<Config>,
    running: Arc<AtomicBool>,
    /// 界面「取消」按钮置位；pipeline 在检查点退出
    cancel: Arc<AtomicBool>,
    config_path: PathBuf,
    /// 启动时从命令行带进来的路径（右键菜单会传 "%1"）
    initial_paths: Vec<String>,
    /// 右键「解压到指定目录」启动：先弹目录选择框
    pick_dir_on_start: bool,
    /// 右键带路径启动：走小窗进度模式，完成后自动关
    quick_mode: bool,
    /// 第二个实例转发进来的参数：(路径, 是否要先选目录)
    external: Mutex<Option<(Vec<String>, bool)>>,
    /// 右键「解压到上次目录」带上来的落点
    start_dest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    sevenzip: String,
    workdir: String,
    max_depth: u32,
    max_password_attempts: usize,
    delete_intermediate: bool,
    overwrite_existing: bool,
    skip_done: bool,
}

impl Settings {
    fn from_config(cfg: &Config) -> Self {
        Self {
            sevenzip: cfg.sevenzip_path.to_string_lossy().to_string(),
            workdir: cfg.workdir.to_string_lossy().to_string(),
            max_depth: cfg.max_depth,
            max_password_attempts: cfg.max_password_attempts,
            delete_intermediate: cfg.delete_intermediate,
            overwrite_existing: cfg.overwrite_existing,
            skip_done: cfg.skip_done,
        }
    }

    fn apply(&self, cfg: &mut Config) -> Result<(), String> {
        let sevenzip = if self.sevenzip.trim().is_empty() {
            None
        } else {
            Some(self.sevenzip.trim())
        };
        let workdir = if self.workdir.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.workdir.trim()))
        };
        let fresh = Config::create(sevenzip, workdir.as_deref()).map_err(|e| e.to_string())?;
        cfg.sevenzip_path = fresh.sevenzip_path;
        cfg.workdir = fresh.workdir;
        cfg.max_depth = self.max_depth.max(1);
        cfg.max_password_attempts = self.max_password_attempts.max(1);
        cfg.delete_intermediate = self.delete_intermediate;
        cfg.overwrite_existing = self.overwrite_existing;
        cfg.skip_done = self.skip_done;
        Ok(())
    }
}

fn config_path() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("解压开镜").join("config.json")
}

fn load_settings() -> (Config, Settings) {
    let mut cfg = Config::create(None, None).unwrap_or_else(|_| {
        // 7z 找不到也要让界面能开：给一个占位路径，用户可在设置里改
        let mut c = Config {
            sevenzip_path: PathBuf::from("7z.exe"),
            workdir: std::env::temp_dir().join("jieya_workspace"),
            vault_path: Vault::default_path(),
            max_depth: 5,
            max_total_uncompressed: 0,
            max_compression_ratio: 1000.0,
            ratio_floor_bytes: 1024 * 1024 * 1024,
            max_password_attempts: 20,
            delete_intermediate: true,
            keep_original: true,
            sniff_archives: true,
            overwrite_existing: false,
            skip_done: true,
            list_timeout_secs: 120,
            extract_timeout_secs: 3600,
            cloud_unlock: false,
            cloud_unlock_timeout_secs: 10,
            cloud_unlock_udid: String::new(),
        };
        c.workdir = std::env::temp_dir().join("jieya_workspace");
        c
    });
    let path = config_path();
    let mut settings = Settings::from_config(&cfg);
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(saved) = serde_json::from_str::<Settings>(&text) {
            if saved.apply(&mut cfg).is_ok() {
                settings = saved;
            }
        }
    }
    (cfg, settings)
}

fn event_json(ev: &Event) -> Value {
    match ev {
        Event::TaskStarted {
            task_id,
            archive,
            depth,
        } => json!({
            "kind": "started", "taskId": task_id,
            "archive": archive.to_string_lossy(), "depth": depth
        }),
        Event::TaskInfo {
            task_id,
            format,
            archive_size,
            total_uncompressed,
            file_count,
            encrypted,
            volumes,
        } => json!({
            "kind": "info", "taskId": task_id, "format": format,
            "archiveSize": archive_size, "total": total_uncompressed,
            "files": file_count, "encrypted": encrypted, "volumes": volumes
        }),
        Event::Phase {
            task_id,
            stage,
            frac,
            message,
        } => {
            json!({
                "kind": "phase", "taskId": task_id,
                "stage": *stage as u8,
                "frac": frac,
                "message": message
            })
        }
        Event::Progress { task_id, percent } => {
            json!({ "kind": "progress", "taskId": task_id, "percent": percent })
        }
        Event::TaskDone {
            task_id,
            archive,
            out_dir,
        } => json!({
            "kind": "done", "taskId": task_id,
            "archive": archive.to_string_lossy(), "outDir": out_dir.to_string_lossy()
        }),
        Event::TaskFailed {
            task_id,
            archive,
            reason,
            needs_password,
        } => json!({
            "kind": "failed", "taskId": task_id,
            "archive": archive.to_string_lossy(), "reason": reason,
            "needsPassword": needs_password
        }),
        Event::TaskSkipped {
            task_id,
            archive,
            reason,
        } => json!({
            "kind": "skipped", "taskId": task_id,
            "archive": archive.to_string_lossy(), "reason": reason
        }),
        Event::NestedFound { task_id, archive } => json!({
            "kind": "nested", "taskId": task_id, "archive": archive.to_string_lossy()
        }),
        Event::NameRepaired {
            task_id,
            count,
            encoding,
            sample,
        } => json!({
            "kind": "renamed", "taskId": task_id, "count": count,
            "encoding": encoding,
            "sample": sample.as_ref().map(|(a, b)| json!([a, b]))
        }),
        Event::Warning { task_id, message } => json!({
            "kind": "warning", "taskId": task_id, "message": message
        }),
    }
}

// ---------------------------------------------------------------------------
// 命令
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?;
    let settings = Settings::from_config(&cfg);
    let sz = SevenZip::new(cfg.sevenzip_path.clone(), 30, 60);
    Ok(json!({
        "settings": settings,
        "sevenzipVersion": sz.version().unwrap_or_else(|e| e.to_string()),
        "sevenzipOk": cfg.sevenzip_path.is_file(),
        "vaultPath": cfg.vault_path.to_string_lossy(),
        "dataDir": config_path().parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: Settings) -> Result<Value, String> {
    {
        let mut cfg = state.cfg.lock().map_err(|e| e.to_string())?;
        settings.apply(&mut cfg)?;
    }
    std::fs::write(
        &state.config_path,
        serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("保存设置失败: {e}"))?;
    get_settings(state)
}

#[tauri::command]
fn pick_inputs(folder: bool) -> Vec<String> {
    let dialog = rfd::FileDialog::new().add_filter(
        "压缩包",
        &[
            "zip", "rar", "7z", "cbz", "cbr", "tar", "gz", "bz2", "xz", "cab", "iso", "001",
        ],
    );
    if folder {
        dialog
            .pick_folder()
            .map(|p| vec![p.to_string_lossy().to_string()])
            .unwrap_or_default()
    } else {
        dialog
            .pick_files()
            .map(|ps| {
                ps.into_iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[tauri::command]
fn pick_folder(window: tauri::WebviewWindow) -> Option<String> {
    // 带上父窗口：无主的系统对话框在 Windows 上要先抢焦点，弹出要慢半秒
    rfd::FileDialog::new()
        .set_parent(&window)
        .pick_folder()
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn pick_sevenzip(window: tauri::WebviewWindow) -> Option<String> {
    rfd::FileDialog::new()
        .set_parent(&window)
        .add_filter("7z.exe", &["exe"])
        .pick_file()
        .map(|p| p.to_string_lossy().to_string())
}

/// 没装 7-Zip 时，环境面板点一下直接去官网（只开固定地址，不接受任意 URL）
#[tauri::command]
fn open_sevenzip_site() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new("cmd")
            .args(["/c", "start", "", "https://www.7-zip.org/"])
            .creation_flags(0x0800_0000)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        Err("仅支持 Windows".into())
    }
}

// ---------------------------------------------------------------------------
// 输出目录：轻量自绘选择器（只读一层目录，点开即用，不建系统对话框）
// ---------------------------------------------------------------------------

fn last_dest_file() -> PathBuf {
    config_path().with_file_name("last_dest.txt")
}

/// 上次用过的输出目录；目录已经不在了就当没有
fn read_last_dest() -> Option<PathBuf> {
    let text = std::fs::read_to_string(last_dest_file()).ok()?;
    let p = PathBuf::from(text.trim());
    p.is_dir().then_some(p)
}

fn save_last_dest(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    let f = last_dest_file();
    if let Some(parent) = f.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(f, dir.to_string_lossy().as_bytes());
}

fn drive_roots() -> Vec<PathBuf> {
    (b'A'..=b'Z')
        .filter_map(|c| {
            let root = format!("{}:\\", c as char);
            std::fs::metadata(&root).ok().map(|_| PathBuf::from(root))
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DirItem {
    name: String,
    path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DirListing {
    path: String,
    parent: Option<String>,
    items: Vec<DirItem>,
    roots: Vec<String>,
    error: Option<String>,
}

#[tauri::command]
fn list_dirs(path: Option<String>) -> DirListing {
    let roots = drive_roots();
    let roots_s: Vec<String> = roots
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let target = path
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(read_last_dest)
        .unwrap_or_else(|| {
            roots
                .first()
                .cloned()
                .unwrap_or_else(|| PathBuf::from("C:\\"))
        });

    let mut items: Vec<DirItem> = Vec::new();
    let mut error = None;
    match std::fs::read_dir(&target) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                // 系统隐藏目录：没权限读，列出来只会点出错误
                if name == "$RECYCLE.BIN" || name == "System Volume Information" {
                    continue;
                }
                items.push(DirItem {
                    name,
                    path: p.to_string_lossy().to_string(),
                });
            }
            items.sort_by_key(|i| i.name.to_lowercase());
        }
        Err(e) => error = Some(format!("读不了这个目录：{e}")),
    }

    DirListing {
        path: target.to_string_lossy().to_string(),
        parent: target
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .filter(|p| !p.is_empty()),
        items,
        roots: roots_s,
        error,
    }
}

/// 在指定父目录下新建一个文件夹（目录选择器用）。
/// 只接受单层名字：带分隔符或 `..` 的一律拒绝，避免从界面越出当前目录。
#[tauri::command]
fn create_dir(parent: String, name: String) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name == "." || name == ".." {
        return Err("文件夹名不能为空".into());
    }
    if name.chars().any(|c| {
        matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control()
    }) {
        return Err("文件夹名包含 Windows 不允许的字符".into());
    }
    let parent = PathBuf::from(parent);
    if !parent.is_dir() {
        return Err("当前路径不是有效目录".into());
    }
    let target = parent.join(name);
    if target.exists() {
        return Err("同名文件或文件夹已存在".into());
    }
    std::fs::create_dir(&target).map_err(|e| format!("创建失败: {e}"))?;
    Ok(target.to_string_lossy().to_string())
}

/// 给界面的一排快捷落点：包所在目录 / 上次目录 / 桌面 / 下载（去重后最多 6 个）
#[tauri::command]
fn dest_options(paths: Vec<String>) -> Vec<Value> {
    let mut items: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = Default::default();

    fn add(
        label: &str,
        p: PathBuf,
        items: &mut Vec<(String, String)>,
        seen: &mut std::collections::HashSet<String>,
    ) {
        if !p.is_dir() {
            return;
        }
        let s = p.to_string_lossy().to_string();
        if !seen.insert(s.clone()) {
            return;
        }
        items.push((label.to_string(), s));
    }

    if let Some(first) = paths.first() {
        let p = Path::new(first);
        let base = if p.is_dir() {
            Some(p.to_path_buf())
        } else {
            p.parent().map(|x| x.to_path_buf())
        };
        if let Some(b) = base {
            add("包所在目录", b, &mut items, &mut seen);
        }
    }
    if let Some(last) = read_last_dest() {
        add("上次目录", last, &mut items, &mut seen);
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        for (label, sub) in [("桌面", "Desktop"), ("下载", "Downloads")] {
            add(label, Path::new(&home).join(sub), &mut items, &mut seen);
        }
    }
    for root in drive_roots() {
        if items.len() >= 6 {
            break;
        }
        let label = format!(
            "{} 盘",
            root.to_string_lossy().chars().next().unwrap_or('C')
        );
        add(&label, root, &mut items, &mut seen);
    }

    items
        .into_iter()
        .map(|(label, path)| json!({ "label": label, "path": path }))
        .collect()
}

#[tauri::command]
fn enter_picker(window: tauri::WebviewWindow) -> Result<(), String> {
    window
        .set_min_size(Some(tauri::LogicalSize::new(760.0, 470.0)))
        .map_err(|e| e.to_string())?;
    window
        .set_size(tauri::LogicalSize::new(820.0, 580.0))
        .map_err(|e| e.to_string())?;
    window.set_resizable(true).map_err(|e| e.to_string())?;
    let _ = window.center();
    Ok(())
}

#[tauri::command]
fn exit_picker(window: tauri::WebviewWindow) -> Result<(), String> {
    window
        .set_min_size(Some(tauri::LogicalSize::new(580.0, 190.0)))
        .map_err(|e| e.to_string())?;
    window
        .set_size(tauri::LogicalSize::new(640.0, 210.0))
        .map_err(|e| e.to_string())?;
    window.set_resizable(false).map_err(|e| e.to_string())?;
    let _ = window.center();
    Ok(())
}

#[tauri::command]
fn pick_save(default_name: String) -> Option<String> {
    rfd::FileDialog::new()
        .add_filter("密码库备份", &["vault"])
        .set_file_name(&default_name)
        .save_file()
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn pick_backup() -> Option<String> {
    rfd::FileDialog::new()
        .add_filter("密码库备份", &["vault"])
        .pick_file()
        .map(|p| p.to_string_lossy().to_string())
}

#[tauri::command]
fn vault_export(
    state: State<'_, AppState>,
    dest: String,
    password: String,
) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    let r = jieya_core::export_vault(
        &vault,
        Path::new(&dest),
        &password,
        jieya_core::bundle::DEFAULT_N_LOG2,
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({
        "path": r.path.to_string_lossy(), "entries": r.entries,
        "plaintextBytes": r.plaintext_bytes, "bundleBytes": r.bundle_bytes
    }))
}

#[tauri::command]
fn vault_import(
    state: State<'_, AppState>,
    src: String,
    password: String,
) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    let r =
        jieya_core::import_vault(&vault, Path::new(&src), &password).map_err(|e| e.to_string())?;
    Ok(json!({
        "path": r.path.to_string_lossy(), "added": r.added, "merged": r.merged,
        "total": r.total, "exportedAt": r.exported_at
    }))
}

#[tauri::command]
fn cancel_extract(state: State<'_, AppState>) -> Result<(), String> {
    if !state.running.load(Ordering::SeqCst) {
        return Err("当前没有正在运行的任务".into());
    }
    state.cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
fn start_extract(
    state: State<'_, AppState>,
    paths: Vec<String>,
    destination: Option<String>,
    password: Option<String>,
    on_event: Channel<Value>,
) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("已有任务正在运行，等它结束再试".into());
    }
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let running = state.running.clone();
    let cancel = state.cancel.clone();
    // 上一轮如果点过取消，重新开始前必须复位
    cancel.store(false, Ordering::SeqCst);

    // 记住这次落点，右键「解压到上次目录」下次才有东西可用
    if let Some(dest) = destination.as_deref() {
        save_last_dest(Path::new(dest));
    }

    std::thread::spawn(move || {
        let mut pipeline = Pipeline::new(cfg);
        pipeline.skip_done = pipeline.cfg.skip_done;
        pipeline.set_cancel(cancel.clone());
        pipeline.set_destination(
            destination
                .filter(|d| !d.trim().is_empty())
                .map(PathBuf::from),
        );
        pipeline.set_password(password.filter(|p| !p.is_empty()));
        let progress_channel = on_event.clone();
        let on = |ev: Event| {
            let _ = progress_channel.send(event_json(&ev));
        };
        let input: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let started = std::time::Instant::now();
        let result = pipeline.run(&input, jieya_core::output::OutputMode::SameDir, &on);
        let payload = match result {
            Ok(report) => json!({
                "kind": "summary",
                "extracted": report.extracted,
                "failed": report.failed,
                "needsPassword": report.needs_password,
                "cancelled": report.cancelled,
                "skipped": report.skipped,
                "elapsedMs": started.elapsed().as_millis() as u64,
            }),
            Err(e) => json!({ "kind": "summary", "error": e.to_string() }),
        };
        let _ = on_event.send(payload);
        running.store(false, Ordering::SeqCst);
    });
    Ok(())
}

#[tauri::command]
fn detect_paths(state: State<'_, AppState>, paths: Vec<String>) -> Result<Vec<Value>, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let sz = SevenZip::new(cfg.sevenzip_path.clone(), 120, 60);
    let inputs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    let mut out = Vec::new();
    for input in jieya_core::detect::collect_inputs(&inputs) {
        match jieya_core::probe::probe(&sz, &input) {
            Ok(info) => out.push(json!({
                "path": input.to_string_lossy(),
                "format": info.format_name,
                "archiveSize": info.archive_size,
                "total": info.total_uncompressed,
                "files": info.file_count,
                "dirs": info.dir_count,
                "encrypted": info.flag_encrypted || info.needs_password_for_listing,
                "volumes": info.volume_count,
            })),
            Err(e) => out.push(json!({
                "path": input.to_string_lossy(), "error": e.to_string()
            })),
        }
    }
    Ok(out)
}

#[tauri::command]
fn vault_list(
    state: State<'_, AppState>,
    keyword: String,
    limit: usize,
) -> Result<Vec<Value>, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    let entries = vault
        .query(&keyword, None, "source", false, limit.max(1))
        .map_err(|e| e.to_string())?;
    Ok(entries
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id, "password": e.password, "source": e.source,
                "hitCount": e.hit_count, "createdAt": e.created_at, "lastHitAt": e.last_hit_at
            })
        })
        .collect())
}

#[tauri::command]
fn vault_add(state: State<'_, AppState>, password: String, source: String) -> Result<(), String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    vault
        .add_manual(&password, source.trim())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_delete(state: State<'_, AppState>, id: i64) -> Result<bool, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    // 先把密码本体取出来：库记录删掉后就查不到了，而命中缓存要靠它去清
    let entry = vault.get(id).map_err(|e| e.to_string())?;
    let deleted = vault.delete(id).map_err(|e| e.to_string())?;
    if deleted {
        if let Some(entry) = entry {
            // archive_hits 里也是明文；不清掉的话，这把「已删除」的密码仍会被当成首选候选
            if let Ok(store) = TaskStore::open(&cfg.vault_path) {
                let _ = store.forget_password(&entry.password);
            }
        }
    }
    Ok(deleted)
}

/// 清空「包指纹 → 上次用过的密码」缓存。密码库本身不动。
#[tauri::command]
fn vault_clear_hits(state: State<'_, AppState>) -> Result<usize, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let store = TaskStore::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    store.clear_hits().map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_stats(state: State<'_, AppState>) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let vault = Vault::open(&cfg.vault_path).map_err(|e| e.to_string())?;
    let count = vault.count().map_err(|e| e.to_string())?;
    let sources = vault.sources().map_err(|e| e.to_string())?;
    // 命中缓存与密码库同库；打不开就报 0，不影响密码库本身
    let hits = TaskStore::open(&cfg.vault_path)
        .and_then(|s| s.hits_count())
        .unwrap_or(0);
    Ok(json!({
        "count": count,
        "hits": hits,
        "sources": sources.into_iter().map(|s| json!({
            "source": s.source, "count": s.count
        })).collect::<Vec<_>>()
    }))
}

#[tauri::command]
fn cleanup_scan(state: State<'_, AppState>) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let store = TaskStore::open(&cfg.vault_path).ok();
    let leftovers = cleanup::scan(&cfg.workdir, store.as_ref(), 500_000);
    let total: u64 = leftovers.iter().map(|l| l.size).sum();
    Ok(json!({
        "workdir": cfg.workdir.to_string_lossy(),
        "totalBytes": total,
        "items": leftovers.iter().map(|l| json!({
            "path": l.path.to_string_lossy(),
            "taskId": l.task_id,
            "kind": l.kind.label(),
            "safe": l.safe(),
            "reason": l.reason,
            "size": l.size,
            "files": l.files,
        })).collect::<Vec<_>>()
    }))
}

#[tauri::command]
fn cleanup_prune(
    state: State<'_, AppState>,
    allow_unsafe: bool,
    paths: Vec<String>,
) -> Result<Value, String> {
    let cfg = state.cfg.lock().map_err(|e| e.to_string())?.clone();
    let store = TaskStore::open(&cfg.vault_path).ok();
    let mut leftovers = cleanup::scan(&cfg.workdir, store.as_ref(), 500_000);
    if !paths.is_empty() {
        leftovers.retain(|l| paths.iter().any(|p| Path::new(p) == l.path));
    }
    let (freed, errors) = cleanup::prune(&leftovers, &cfg.workdir, allow_unsafe);
    Ok(json!({ "freed": freed, "errors": errors }))
}

#[tauri::command]
fn encoding_detail(path: String) -> Result<Value, String> {
    let p = PathBuf::from(&path);
    Ok(match name_repair::detect_name_encoding(&p, 4000) {
        Some(v) => json!({
            "label": v.label, "names": v.names, "confident": v.confident,
            "margin": v.margin, "reason": v.reason, "describe": v.describe(),
            "scores": v.scores.iter().map(|(k, s)| json!([k, s])).collect::<Vec<_>>()
        }),
        None => json!({ "describe": "判不了（不是 zip／没有条目名／打不开）" }),
    })
}

#[tauri::command]
fn startup_paths(state: State<'_, AppState>) -> Vec<String> {
    state.initial_paths.clone()
}

#[tauri::command]
fn startup_pick_dir(state: State<'_, AppState>) -> bool {
    state.pick_dir_on_start
}

#[tauri::command]
fn startup_quick(state: State<'_, AppState>) -> bool {
    state.quick_mode
}

/// 右键「解压到上次目录」进来时，直接给出落点（没记录过则为 None，前端退回到选目录）
#[tauri::command]
fn startup_dest(state: State<'_, AppState>) -> Option<String> {
    state.start_dest.clone()
}

/// 取走第二个实例转发进来的参数（取一次就清空，避免重复处理）
#[tauri::command]
fn take_external(state: State<'_, AppState>) -> Option<Value> {
    let (paths, pick) = state.external.lock().ok()?.take()?;
    Some(json!({ "paths": paths, "pick": pick }))
}

#[tauri::command]
fn win_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_toggle_max(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_maximized().unwrap_or(false) {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[tauri::command]
fn win_is_max(window: tauri::WebviewWindow) -> bool {
    window.is_maximized().unwrap_or(false)
}

#[tauri::command]
fn show_window(window: tauri::WebviewWindow) -> Result<(), String> {
    // 窗口创建时是隐藏的，前端把主界面/小窗排好后再显示，避免启动时闪一下主 UI。
    window.show().map_err(|e| e.to_string())?;
    let _ = window.set_focus();
    Ok(())
}

#[tauri::command]
fn enter_quick(window: tauri::WebviewWindow) -> Result<(), String> {
    // 高度按内容量：前端量完首屏再调 resize_quick，这里给一个紧凑的兜底值
    window
        .set_min_size(Some(tauri::LogicalSize::new(580.0, 190.0)))
        .map_err(|e| e.to_string())?;
    window
        .set_size(tauri::LogicalSize::new(640.0, 210.0))
        .map_err(|e| e.to_string())?;
    let _ = window.set_resizable(false);
    let _ = window.set_maximizable(false);
    let _ = window.center();
    Ok(())
}

/// 小窗按内容长高：密码框、底部按钮只在需要时占位置，不预留空白
#[tauri::command]
fn resize_quick(window: tauri::WebviewWindow, height: f64) -> Result<(), String> {
    let h = height.clamp(190.0, 460.0).round();
    window
        .set_size(tauri::LogicalSize::new(640.0, h))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn close_window(window: tauri::WebviewWindow) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

const MENU_KEY: &str = r"HKCU\Software\Classes\Directory\shell\JieyaKaiming";
const MENU_BG_KEY: &str = r"HKCU\Software\Classes\Directory\Background\shell\JieyaKaiming";
const MENU_FILE_KEY: &str = r"HKCU\Software\Classes\*\shell\JieyaKaiming";

fn reg(args: &[&str]) -> Result<(), String> {
    // 用 reg.exe 而不是引 winreg：只为一条菜单多带一个 crate 不划算
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("reg.exe");
        cmd.args(args).creation_flags(0x0800_0000);
        let out = cmd.output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
    }
    Ok(())
}

fn exe_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

#[tauri::command]
fn install_menu() -> Result<String, String> {
    let exe = exe_path();
    if exe.is_empty() {
        return Err("拿不到 exe 路径".into());
    }
    for key in [MENU_KEY, MENU_BG_KEY] {
        let _ = reg(&["delete", key, "/f"]);
    }
    {
        let (key, arg) = (MENU_FILE_KEY, "%1");
        // 旧的单条命令值要删掉，否则菜单不会展开成子菜单；
        // 整棵 shell 子树一起清，免得旧版本留下的条目混在新菜单里
        let _ = reg(&["delete", &format!("{key}\\command"), "/f"]);
        let _ = reg(&["delete", &format!("{key}\\shell"), "/f"]);
        reg(&["add", key, "/v", "MUIVerb", "/d", "解压开镜", "/f"])?;
        reg(&["add", key, "/v", "SubCommands", "/d", "", "/f"])?;
        reg(&["add", key, "/v", "Icon", "/d", &exe, "/f"])?;

        let here = format!("{key}\\shell\\01here");
        reg(&["add", &here, "/ve", "/d", "解压到当前目录", "/f"])?;
        reg(&[
            "add",
            &format!("{here}\\command"),
            "/ve",
            "/d",
            &format!("\"{exe}\" \"{arg}\""),
            "/f",
        ])?;

        let pick = format!("{key}\\shell\\03pick");
        reg(&["add", &pick, "/ve", "/d", "选择目录解压…", "/f"])?;
        reg(&[
            "add",
            &format!("{pick}\\command"),
            "/ve",
            "/d",
            &format!("\"{exe}\" --pick-dir \"{arg}\""),
            "/f",
        ])?;

        // 「解压到上次目录」：点开就开始，连对话框都不用等
        let last = format!("{key}\\shell\\02last");
        reg(&["add", &last, "/ve", "/d", "解压到上次目录", "/f"])?;
        reg(&[
            "add",
            &format!("{last}\\command"),
            "/ve",
            "/d",
            &format!("\"{exe}\" --last-dir \"{arg}\""),
            "/f",
        ])?;
    }
    Ok("已添加右键菜单（仅对文件生效）".into())
}

#[tauri::command]
fn remove_menu() -> Result<String, String> {
    for key in [MENU_KEY, MENU_BG_KEY, MENU_FILE_KEY] {
        let _ = reg(&["delete", key, "/f"]);
    }
    Ok("已移除右键菜单".into())
}

/// 前端把异常写到这个文件，出问题时能对着看，不用开 DevTools
#[tauri::command]
fn js_note(message: String) {
    let f = config_path().with_file_name("ui.log");
    if let Some(parent) = f.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&f) {
        if meta.len() > 512 * 1024 {
            let _ = std::fs::remove_file(&f);
        }
    }
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&f)
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(file, "[{now}] {message}");
    }
}

#[tauri::command]
fn reveal(path: String) -> Result<(), String> {
    let p = PathBuf::from(&path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("explorer.exe");
        if p.is_file() {
            cmd.arg("/select,").arg(&p);
        } else {
            cmd.arg(&p);
        }
        // 不弹黑窗
        cmd.creation_flags(0x0800_0000);
        cmd.spawn().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() {
    let (cfg, _settings) = load_settings();
    let config_path = config_path();
    if let Some(parent) = config_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    // 预热 7z：第一次启动它要付 Windows 加载 + 杀软扫描（约 25 ms）。
    // 这里在窗口起来之前丢到后台线程跑一遍，用户第一次解压就不用再等这一下。
    {
        let exe = cfg.sevenzip_path.clone();
        std::thread::spawn(move || {
            let sz = SevenZip::new(exe, 30, 60);
            let _ = sz.version();
        });
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let pick_flag = args.iter().any(|a| a == "--pick-dir");
    let last_flag = args.iter().any(|a| a == "--last-dir");
    let start_dest = if last_flag {
        read_last_dest().map(|p| p.to_string_lossy().to_string())
    } else {
        None
    };
    // 「解压到上次目录」但还没记录过落点：退回选目录
    let pick_dir_on_start = pick_flag || (last_flag && start_dest.is_none());
    let initial_paths: Vec<String> = args
        .into_iter()
        .filter(|a| !a.starts_with('-'))
        .filter(|a| Path::new(a).exists())
        .collect();
    let quick_mode = !initial_paths.is_empty();

    tauri::Builder::default()
        // 单实例必须第一个注册：右键菜单每次都新起一个进程，冷启动 + 新建 WebView
        // 要 1 秒以上，用户会明显等；已有进程时直接把参数转过去，几乎没有延迟。
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            let pick = argv.iter().any(|a| a == "--pick-dir");
            let paths: Vec<String> = argv
                .into_iter()
                .skip(1)
                .filter(|a| !a.starts_with('-'))
                .filter(|a| Path::new(a).exists())
                .collect();
            if let Some(state) = app.try_state::<AppState>() {
                if let Ok(mut slot) = state.external.lock() {
                    *slot = Some((paths, pick));
                }
            }
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            let _ = app.emit("external-args", ());
        }))
        .manage(AppState {
            cfg: Mutex::new(cfg),
            running: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
            config_path,
            initial_paths,
            pick_dir_on_start,
            quick_mode,
            external: Mutex::new(None),
            start_dest,
        })
        .setup(move |app| {
            // 旧版菜单同时注册在文件夹和空白处；现在只保留「文件」右键，
            // 启动时顺手清掉旧键，避免用户不重装菜单还在空目录看到它
            for key in [MENU_KEY, MENU_BG_KEY] {
                let _ = reg(&["delete", key, "/f"]);
            }
            // 文件右键已安装过的话，顺手把菜单里的 exe 路径更新成当前这份
            if reg(&["query", MENU_FILE_KEY]).is_ok() {
                let _ = install_menu();
            }
            if quick_mode {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.set_min_size(Some(tauri::LogicalSize::new(580.0, 190.0)));
                    let _ = win.set_size(tauri::LogicalSize::new(640.0, 210.0));
                    let _ = win.set_resizable(false);
                    let _ = win.center();
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_settings,
            save_settings,
            pick_inputs,
            pick_folder,
            pick_sevenzip,
            open_sevenzip_site,
            create_dir,
            pick_save,
            pick_backup,
            vault_export,
            vault_import,
            start_extract,
            cancel_extract,
            detect_paths,
            vault_list,
            vault_add,
            vault_delete,
            vault_clear_hits,
            vault_stats,
            cleanup_scan,
            cleanup_prune,
            encoding_detail,
            reveal,
            js_note,
            startup_paths,
            startup_pick_dir,
            startup_quick,
            startup_dest,
            take_external,
            list_dirs,
            dest_options,
            enter_picker,
            exit_picker,
            show_window,
            enter_quick,
            resize_quick,
            win_minimize,
            win_toggle_max,
            win_is_max,
            close_window,
            install_menu,
            remove_menu
        ])
        .run(tauri::generate_context!())
        .expect("启动 Tauri 失败");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_dirs_lists_subdirs_sorted_and_roots_nonempty() {
        let listing = list_dirs(Some("C:\\".into()));
        assert_eq!(listing.path, "C:\\");
        assert!(listing.parent.is_none(), "盘根不应该有上级");
        assert!(!listing.roots.is_empty(), "至少枚举出一个盘符");
        assert!(listing.error.is_none());
        let names: Vec<String> = listing
            .items
            .iter()
            .map(|i| i.name.to_lowercase())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "目录要按名字排好");
    }

    #[test]
    fn list_dirs_bad_path_reports_error_not_panic() {
        let listing = list_dirs(Some("Z:\\nope-not-here".into()));
        assert!(listing.error.is_some());
        assert!(listing.items.is_empty());
    }

    #[test]
    fn dest_options_dedupes_and_includes_archive_parent() {
        let zip = std::env::temp_dir().join("jieya_test_dir").join("a.zip");
        let _ = std::fs::create_dir_all(zip.parent().unwrap());
        let _ = std::fs::write(&zip, b"x");
        let items = dest_options(vec![zip.to_string_lossy().to_string()]);
        let paths: Vec<String> = items
            .iter()
            .map(|v| v["path"].as_str().unwrap_or_default().to_string())
            .collect();
        assert!(paths.contains(&zip.parent().unwrap().to_string_lossy().to_string()));
        let mut uniq = paths.clone();
        uniq.dedup();
        assert_eq!(paths, uniq, "候选落点不能重复");
        assert!(paths.len() <= 6);
    }

    #[test]
    fn create_dir_makes_folder_and_rejects_bad_names() {
        let root = std::env::temp_dir().join(format!("jieya_createdir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root_s = root.to_string_lossy().to_string();

        let made = create_dir(root_s.clone(), "  新建 目录  ".into()).unwrap();
        assert!(std::path::Path::new(&made).is_dir());
        assert_eq!(
            std::path::Path::new(&made)
                .file_name()
                .unwrap()
                .to_string_lossy(),
            "新建 目录"
        );

        for bad in ["", ".", "..", "a/b", "c\\d", "x:y", "q?"] {
            assert!(create_dir(root_s.clone(), bad.into()).is_err(), "{bad:?}");
        }
        assert!(
            create_dir(root_s.clone(), "新建 目录".into()).is_err(),
            "同名要拒绝"
        );
        assert!(create_dir("Z:\\nope-not-here".into(), "x".into()).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
