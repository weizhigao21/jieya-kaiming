const $ = (sel) => document.querySelector(sel);
const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args || {});

// 前端异常落一份日志，出问题不用开 DevTools
window.addEventListener("error", (e) => {
  invoke("js_note", { message: `${e.message} @ ${e.filename}:${e.lineno}` }).catch(() => {});
});
window.addEventListener("unhandledrejection", (e) => {
  invoke("js_note", { message: `promise: ${e.reason && (e.reason.stack || e.reason)}` }).catch(() => {});
});

const taskCards = new Map();
let busy = false;
let selectedId = null;
let runDone = 0, runPwd = 0, runFail = 0;
let startedCount = 0, resolvedCount = 0;
let workdirForOpen = "";

 // ---------------- 工具 ----------------
function fmtBytes(n) {
  if (!n && n !== 0) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

function baseName(p) {
  const parts = String(p).split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

let toastTimer = null;
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
}

function setStatus(text, state) {
  $("#status").textContent = text;
  const dot = $("#statusdot");
  dot.className = "statusdot" + (state ? " " + state : "");
}

// ---------------- 主题 ----------------
function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const use = $("#btn-theme use");
  if (use) use.setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
}
function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem("jieya-theme"); } catch (_) {}
  const preferDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(saved || (preferDark ? "dark" : "light"));
  $("#btn-theme").onclick = () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("jieya-theme", next); } catch (_) {}
  };
}

// ---------------- 统计 ----------------
function updateStats() {
  $("#stat-done").textContent = runDone;
  $("#stat-pwd").textContent = runPwd;
  $("#stat-fail").textContent = runFail;
  const pct = startedCount ? Math.min(100, Math.round((resolvedCount / startedCount) * 100)) : 0;
  $("#run-bar").style.width = pct + "%";
  $("#run-pct").textContent = pct + "%";
}

function resetRun() {
  runDone = runPwd = runFail = 0;
  startedCount = resolvedCount = 0;
  updateStats();
  $("#run-state").textContent = "进行中";
}

// ---------------- 详情 ----------------
function renderDetail(card) {
  const box = $("#detail");
  const openBtn = $("#btn-detail-open");
  if (!card) {
    box.innerHTML = `<p class="detail-empty">选中左侧任务查看详情</p>`;
    openBtn.classList.add("hidden");
    return;
  }
  const d = card.data;
  const rows = [];
  const row = (k, v, mono) => rows.push(`<div class="drow"><span>${k}</span><b class="${mono ? "mono" : ""}">${esc(v)}</b></div>`);
  row("状态", d.statusText || "—");
  row("格式", d.format || "未知");
  row("大小", d.size ? fmtBytes(d.size) : "—");
  row("解压后", d.total ? fmtBytes(d.total) : "—");
  row("文件", d.files != null ? d.files + " 个" : "—");
  if (d.volumes > 1) row("分卷", d.volumes + " 卷");
  row("加密", d.encrypted ? "是" : d.encrypted === false ? "否" : "—");
  row("层级", d.depth > 0 ? `第 ${d.depth + 1} 层` : "顶层");
  if (d.message) row("信息", d.message, true);
  if (d.outDir) row("输出", d.outDir, true);

  // 待密码的顶层包：直接在这里补密码继续，不用重新拖一次
  const needPwd = d.statusKind === "warn" && d.archive && d.depth === 0;
  box.innerHTML = `
    <div class="dname">${esc(baseName(d.archive))}</div>
    <div class="dpath">${esc(d.archive)}</div>
    <div class="dgrid">${rows.join("")}</div>
    ${needPwd ? `<div class="pwdbox"><input id="detail-pwd" type="password" placeholder="输入密码后回车" autocomplete="off" /><button id="detail-unlock" class="btn primary sm">解锁</button></div>` : ""}`;
  openBtn.classList.toggle("hidden", !d.outDir);
  openBtn.onclick = () => d.outDir && invoke("reveal", { path: d.outDir }).catch(() => {});

  if (needPwd) {
    const input = box.querySelector("#detail-pwd");
    const retry = () => {
      const pwd = input.value.trim();
      if (!pwd) { toast("密码不能为空"); input.focus(); return; }
      removeCard(card);
      start([d.archive], null, pwd);
    };
    box.querySelector("#detail-unlock").onclick = retry;
    input.onkeydown = (e) => {
      if (e.key === "Enter") { e.preventDefault(); retry(); }
    };
    setTimeout(() => input.focus(), 0);
  }
}

function removeCard(card) {
  for (const [key, c] of taskCards) {
    if (c === card) taskCards.delete(key);
  }
  card.el.remove();
  if (selectedId != null && !taskCards.has(selectedId)) {
    selectedId = null;
    renderDetail(null);
  }
  updateTaskCount();
  if (!taskCards.size) $("#empty").classList.remove("hidden");
}

function selectCard(id) {
  selectedId = id;
  taskCards.forEach((c, key) => c.el.classList.toggle("selected", key === id));
  renderDetail(taskCards.get(id) || null);
}

function updateTaskCount() {
  const n = taskCards.size;
  $("#task-count").textContent = `${n} 项`;
  $("#btn-clear-2").style.visibility = n ? "visible" : "hidden";
}

// ---------------- 任务卡 ----------------
function cardFor(id, archive, depth) {
  let card = taskCards.get(id);
  if (card) return card;

  const el = document.createElement("div");
  el.className = "task";
  el.innerHTML = `
    <div class="tstate"><svg class="i"><use href="#i-clock"/></svg></div>
    <div class="tmain">
      <div class="tname"><span class="nm"></span><span class="tag"></span></div>
      <div class="tmeta"></div>
    </div>
    <div class="tright"><span class="tstatus">排队中</span></div>
    <div class="tbar"><i></i></div>
  `;
  el.querySelector(".nm").textContent = baseName(archive);
  el.querySelector(".tag").textContent = depth > 0 ? `第 ${depth + 1} 层` : "";
  el.querySelector(".tag").style.display = depth > 0 ? "" : "none";
  el.querySelector(".tmeta").textContent = String(archive || "");
  el.onclick = () => selectCard(id);

  $("#tasks").appendChild(el);
  $("#empty").classList.add("hidden");

  card = {
    el,
    state: el.querySelector(".tstate"),
    name: el.querySelector(".nm"),
    tag: el.querySelector(".tag"),
    meta: el.querySelector(".tmeta"),
    status: el.querySelector(".tstatus"),
    bar: el.querySelector(".tbar"),
    fill: el.querySelector(".tbar > i"),
    data: {
      archive: archive || "",
      depth: depth || 0,
      statusText: "排队中",
      statusKind: "",
      format: "",
      size: 0,
      total: 0,
      files: null,
      volumes: 0,
      encrypted: null,
      message: "",
      outDir: null,
      progress: 0,
    },
  };
  taskCards.set(id, card);
  updateTaskCount();
  if (selectedId == null) selectCard(id);
  else if (selectedId === id) renderDetail(card);
  return card;
}

function setState(card, kind, text, statusText) {
  card.state.className = "tstate" + (kind ? " " + kind : "");
  card.state.querySelector("use").setAttribute("href", "#i-" + (kind === "done" ? "check" : kind === "failed" ? "alert" : kind === "warn" ? "lock" : "clock"));
  card.status.textContent = text;
  card.status.className = "tstatus" + (kind === "done" ? " ok" : kind === "failed" ? " bad" : kind === "warn" ? " warn" : "");
  card.data.statusText = statusText || text;
  card.data.statusKind = kind;
}

function handleEvent(ev) {
  if (!ev || !ev.kind) return;
  if (quickMode) { updateQuick(ev); return; }

  if (ev.kind === "summary") {
    busy = false;
    $("#btn-cancel").classList.add("hidden");
    if (ev.error) {
      setStatus("出错：" + ev.error, "bad");
      $("#run-state").textContent = "出错";
      toast("出错：" + ev.error);
      return;
    }
    const parts = [];
    if (ev.extracted) parts.push(`解压 ${ev.extracted} 个`);
    if (ev.needsPassword) parts.push(`待密码 ${ev.needsPassword} 个`);
    if (ev.cancelled) parts.push(`已取消 ${ev.cancelled} 个`);
    if (ev.failed) parts.push(`失败 ${ev.failed} 个`);
    if (ev.skipped) parts.push(`跳过 ${ev.skipped} 个`);
    const text = parts.length ? parts.join("，") : "没有可处理的压缩包";
    $("#summary").classList.remove("hidden");
    $("#summary-text").textContent = `${text} · 用时 ${(ev.elapsedMs / 1000).toFixed(1)} 秒`;
    $("#run-state").textContent = ev.failed ? "有失败" : ev.cancelled ? "已取消" : "已完成";
    setStatus("就绪", ev.failed ? "bad" : "ok");
    return;
  }

  if (ev.kind === "warning") {
    toast(ev.message || "有分卷缺失，已跳过");
    return;
  }

  const card = ev.taskId !== undefined ? cardFor(ev.taskId, ev.archive || "", ev.depth || 0) : null;
  if (!card) return;
  const d = card.data;

  switch (ev.kind) {
    case "started": {
      if (ev.archive) d.archive = ev.archive;
      if (ev.depth != null) d.depth = ev.depth;
      startedCount++;
      setState(card, "running", "处理中", "处理中");
      if (d.depth > 0) { card.tag.textContent = `第 ${d.depth + 1} 层`; card.tag.style.display = ""; }
      updateStats();
      break;
    }
    case "info": {
      d.format = ev.format || "";
      d.size = ev.archiveSize || 0;
      d.total = ev.total || 0;
      d.files = ev.files ?? null;
      d.volumes = ev.volumes || 0;
      d.encrypted = !!ev.encrypted;
      const bits = [];
      if (d.format) bits.push(d.format);
      bits.push(fmtBytes(d.size));
      if (d.total) bits.push("解压后 " + fmtBytes(d.total));
      if (d.files != null) bits.push(d.files + " 个文件");
      if (d.volumes > 1) bits.push(d.volumes + " 卷");
      if (d.encrypted) bits.push("加密");
      card.meta.textContent = bits.join(" · ");
      break;
    }
    case "phase":
      d.message = ev.message || "";
      card.meta.textContent = d.message;
      break;
    case "progress":
      if (!card.bar.classList.contains("failed") && !card.bar.classList.contains("done")) {
        card.fill.style.width = Math.min(100, ev.percent) + "%";
      }
      if (card.state.classList.contains("running")) card.status.textContent = `解压 ${ev.percent}%`;
      break;
    case "renamed":
      d.message = `已修正 ${ev.count} 个乱码文件名` + (ev.encoding ? `（${ev.encoding}）` : "") +
        (ev.sample ? `，例如 ${ev.sample[0]} → ${ev.sample[1]}` : "");
      card.meta.textContent = d.message;
      break;
    case "nested":
      d.message = "发现内层包：" + baseName(ev.archive);
      card.meta.textContent = d.message;
      break;
    case "done": {
      d.outDir = ev.outDir;
      setState(card, "done", "完成", "完成");
      card.bar.classList.add("done");
      card.fill.style.width = "100%";
      card.meta.textContent = "→ " + ev.outDir;
      runDone++;
      resolvedCount++;
      updateStats();
      break;
    }
    case "failed": {
      const cancelled = ev.reason && ev.reason.includes("已取消");
      if (cancelled) {
        setState(card, "", "已取消", "已取消");
        card.bar.classList.add("cancelled");
        card.meta.textContent = "已取消";
        d.message = "已取消";
        resolvedCount++;
        updateStats();
        break;
      }
      const pwd = ev.needsPassword === true || (ev.reason && ev.reason.includes("密码"));
      setState(card, pwd ? "warn" : "failed", pwd ? "待密码" : "失败", pwd ? "待密码" : "失败");
      card.bar.classList.add("failed");
      card.meta.textContent = ev.reason || "";
      d.message = ev.reason || "";
      if (pwd) runPwd++; else runFail++;
      resolvedCount++;
      updateStats();
      break;
    }
    case "skipped":
      setState(card, "warn", "跳过", "跳过");
      card.meta.textContent = ev.reason || "";
      resolvedCount++;
      updateStats();
      break;
  }
  if (selectedId === ev.taskId) renderDetail(card);
}

// ---------------- 开始解压 ----------------
async function start(paths, destination, password) {
  if (!paths || !paths.length) return;
  if (busy) { toast("已有任务在跑，等它结束"); return; }
  busy = true;
  if (quickMode) {
    quickDest = destination || quickDest || null;
    quickTasks.clear();
    quickFailures = [];
    quickOut = null;
    quickClosing = false;
    clearTimeout(quickCloseTimer);
    quickRunning = true;
    quickBeganAt = Date.now();
    quickLastEvent = quickBeganAt;
    quickLastPct = 0;
    quickTopTotal = paths.length;
    quickTopStarted = 0;
    quickDoneTop = 0;
    // 还没收到 started 事件，先挂一个占位任务，让步骤条从第一步亮起来
    quickCur = { id: -1, archive: paths[0] || "", depth: 0, stage: 0, frac: 0, failed: false };
    quickLastError = "";
    $("#quick-name").textContent = paths.length > 1 ? `${paths.length} 个压缩包` : baseName(paths[0]);
    $("#quick-count").textContent = paths.length > 1 ? `共 ${paths.length} 个包` : "";
    $("#quick-meta").textContent = "等待开始";
    $("#quick-status").className = "";
    $("#quick-status").textContent = "正在启动…";
    $("#quick-note").textContent = "";
    $("#quick-percent").textContent = "0%";
    $("#quick-elapsed").textContent = "0.0 秒";
    $("#quick-fill").className = "quick-fill";
    $("#quick-fill").style.width = "0%";
    $("#quick-pwd").classList.add("hidden");
    $("#quick-foot").classList.add("hidden");
    $("#quick-open").classList.add("hidden");
    quickRender();
    quickFit();
  }
  $("#summary").classList.add("hidden");
  $("#run-state").textContent = "进行中";
  $("#btn-cancel").classList.remove("hidden");
  resetRun();
  setStatus("正在解压…", "run");
  try {
    const channel = new window.__TAURI__.core.Channel();
    channel.onmessage = handleEvent;
    await invoke("start_extract", { paths, destination: destination || null, password: password || null, onEvent: channel });
  } catch (e) {
    busy = false;
    $("#btn-cancel").classList.add("hidden");
    setStatus("就绪", "bad");
    toast(String(e));
    if (quickMode) {
      // 启动失败也要落到小窗上，不然进度条会永远停在第一步
      quickRunning = false;
      $("#quick-status").className = "bad";
      $("#quick-status").textContent = "启动失败";
      $("#quick-note").textContent = String(e).replace(/\s+/g, " ").slice(0, 140);
      quickRender();
      quickFit();
    }
  }
}

async function pick(folder) {
  try {
    const paths = await invoke("pick_inputs", { folder });
    if (paths && paths.length) start(paths);
  } catch (e) { toast(String(e)); }
}

function clearTasks() {
  if (busy) { toast("正在解压，结束后再清空"); return; }
  $("#tasks").innerHTML = "";
  taskCards.clear();
  selectedId = null;
  $("#summary").classList.add("hidden");
  updateTaskCount();
  $("#empty").classList.remove("hidden");
  resetRun();
  $("#run-state").textContent = "空闲";
  renderDetail(null);
}

// ---------------- 拖拽 ----------------
function initDragDrop() {
  const drop = $("#drop");
  window.addEventListener("dragover", (e) => { e.preventDefault(); });
  window.addEventListener("drop", (e) => { e.preventDefault(); });

  if (!window.__TAURI__) return;
  const win = window.__TAURI__.webviewWindow.getCurrentWebviewWindow();
  win.onDragDropEvent((event) => {
    const p = event.payload;
    if (p.type === "enter" || p.type === "over") drop.classList.add("hover");
    else if (p.type === "leave") drop.classList.remove("hover");
    else if (p.type === "drop") {
      drop.classList.remove("hover");
      start(p.paths);
    }
  });
}

// ---------------- 设置 ----------------
async function openSettings() {
  try {
    const info = await invoke("get_settings");
    const s = info.settings;
    $("#set-sevenzip").value = s.sevenzip || "";
    $("#set-workdir").value = s.workdir || "";
    $("#set-depth").value = s.maxDepth;
    $("#set-pwd").value = s.maxPasswordAttempts;
    $("#set-delete").checked = !!s.deleteIntermediate;
    $("#set-overwrite").checked = !!s.overwriteExisting;
    $("#set-skip").checked = !!s.skipDone;
    $("#env-info").textContent =
      `7z：${info.sevenzipVersion || "未检测到"}（${info.sevenzipOk ? "可用" : "不可用"}）\n` +
      `数据目录：${info.dataDir}\n密码库：${info.vaultPath}`;
    applyEnv(info);
    $("#modal-settings").classList.remove("hidden");
  } catch (e) { toast(String(e)); }
}

function short7z(v) {
  if (!v) return "未找到";
  const m = String(v).match(/7-Zip\s+([\d.]+)(?:\s*\((x64|x86)\))?/i);
  if (m) return m[1] + (m[2] ? ` (${m[2]})` : "");
  return String(v).slice(0, 20);
}

function applyEnv(info) {
  const ok = !!info.sevenzipOk;
  $("#env").textContent = `v${info.version} · ${ok ? "7z 就绪" : "7z 缺失"}`;
  if ($("#env-version")) $("#env-version").textContent = "v" + info.version;
  const el = $("#env-7z");
  if (el) {
    el.textContent = ok ? short7z(info.sevenzipVersion) : "未检测到 · 去安装";
    el.classList.toggle("missing", !ok);
    el.title = ok ? (info.sevenzipVersion || "") : "点击打开 7-Zip 官网下载";
    el.onclick = ok
      ? null
      : () => invoke("open_sevenzip_site").catch((e) => toast(String(e)));
  }
  workdirForOpen = (info.settings && info.settings.workdir) || info.dataDir || "";
  if ($("#env-workdir")) {
    $("#env-workdir").textContent = workdirForOpen || "—";
    $("#env-workdir").title = workdirForOpen || "";
  }
}

async function saveSettings() {
  const settings = {
    sevenzip: $("#set-sevenzip").value.trim(),
    workdir: $("#set-workdir").value.trim(),
    maxDepth: Number($("#set-depth").value) || 5,
    maxPasswordAttempts: Number($("#set-pwd").value) || 20,
    deleteIntermediate: $("#set-delete").checked,
    overwriteExisting: $("#set-overwrite").checked,
    skipDone: $("#set-skip").checked,
  };
  try {
    const info = await invoke("save_settings", { settings });
    applyEnv(info);
    $("#modal-settings").classList.add("hidden");
    toast("设置已保存");
  } catch (e) { toast(String(e)); }
}

// ---------------- 密码库 ----------------
async function loadVault() {
  try {
    const keyword = $("#vault-search").value.trim();
    const rows = await invoke("vault_list", { keyword, limit: 500 });
    const stats = await invoke("vault_stats");
    $("#vault-count").textContent = `${stats.count} 条`;
    const hits = $("#vault-hits");
    if (hits) hits.textContent = `命中缓存 ${stats.hits ?? 0} 个包`;
    const box = $("#vault-rows");
    box.innerHTML = "";
    if (!rows.length) {
      box.innerHTML = `<div class="row"><span>暂无记录</span><span></span><span></span><span></span></div>`;
    }
    for (const r of rows) {
      const row = document.createElement("div");
      row.className = "row";
      row.innerHTML = `<span></span><span></span><span></span><button>删除</button>`;
      row.children[0].textContent = r.password;
      row.children[1].textContent = r.source || "-";
      row.children[2].textContent = r.hitCount ?? 0;
      row.children[3].onclick = async () => {
        const btn = row.children[3];
        // 密码删了就找不回来：两段式确认，防手滑
        if (btn.dataset.armed !== "1") {
          btn.dataset.armed = "1";
          btn.textContent = "确认删除";
          setTimeout(() => {
            btn.dataset.armed = "0";
            btn.textContent = "删除";
          }, 2500);
          return;
        }
        try {
          await invoke("vault_delete", { id: r.id });
          loadVault();
        } catch (e) { toast(String(e)); }
      };
      box.appendChild(row);
    }
  } catch (e) { toast(String(e)); }
}

async function addVault() {
  const password = $("#vault-new-pwd").value;
  if (!password.trim()) { toast("密码不能为空"); return; }
  try {
    await invoke("vault_add", { password, source: $("#vault-new-src").value });
    $("#vault-new-pwd").value = "";
    $("#vault-new-src").value = "";
    loadVault();
  } catch (e) { toast(String(e)); }
}

async function exportVault() {
  const pass = $("#vault-backup-pass").value;
  if (!pass.trim()) { toast("先填备份口令"); return; }
  try {
    const today = new Date().toISOString().slice(0, 10);
    const dest = await invoke("pick_save", { defaultName: `passwords-${today}.vault` });
    if (!dest) return;
    const r = await invoke("vault_export", { dest, password: pass });
    toast(`已导出 ${r.entries} 条 → ${r.path}`);
  } catch (e) { toast(String(e)); }
}

async function importVault() {
  const pass = $("#vault-backup-pass").value;
  if (!pass.trim()) { toast("先填备份口令"); return; }
  try {
    const src = await invoke("pick_backup");
    if (!src) return;
    const r = await invoke("vault_import", { src, password: pass });
    toast(`合并完成：新增 ${r.added} 条，更新 ${r.merged} 条，共 ${r.total} 条`);
    loadVault();
  } catch (e) { toast(String(e)); }
}

/// 清空「包 → 上次用过的密码」缓存。密码库不动，只是下次要重新试密码。
/// 两段式确认：缓存清掉后老包会退回慢路径，手滑点不得。
async function clearHits() {
  const btn = $("#btn-vault-clear-hits");
  if (!btn) return;
  if (btn.dataset.armed !== "1") {
    btn.dataset.armed = "1";
    btn.textContent = "确认清空";
    setTimeout(() => {
      btn.dataset.armed = "0";
      btn.textContent = "清空命中缓存";
    }, 2500);
    return;
  }
  btn.dataset.armed = "0";
  btn.textContent = "清空命中缓存";
  try {
    const n = await invoke("vault_clear_hits");
    toast(`已清空 ${n} 条命中缓存`);
    loadVault();
  } catch (e) { toast(String(e)); }
}

// ---------------- 清理 ----------------
let cleanItems = [];

async function scanClean() {
  try {
    const data = await invoke("cleanup_scan");
    cleanItems = data.items || [];
    $("#clean-head").textContent =
      `工作目录：${data.workdir} · 合计 ${cleanItems.length} 项，${fmtBytes(data.totalBytes)}`;
    const list = $("#clean-list");
    list.innerHTML = "";
    if (!cleanItems.length) {
      list.innerHTML = `<p class="hint">没有残留，很干净。</p>`;
      return;
    }
    cleanItems.forEach((item, idx) => {
      const el = document.createElement("div");
      el.className = "clean-item" + (item.safe ? "" : " danger");
      el.innerHTML = `
        <input type="checkbox" ${item.safe ? "checked" : ""} data-idx="${idx}" />
        <div><strong></strong><small></small></div>
        <span class="size"></span>`;
      el.querySelector("strong").textContent = `${item.kind} · ${item.path}`;
      el.querySelector("small").textContent = item.reason;
      el.querySelector(".size").textContent = fmtBytes(item.size);
      list.appendChild(el);
    });
  } catch (e) { toast(String(e)); }
}

let pruneArmed = false;
let pruneTimer = null;

async function pruneClean() {
  const checked = Array.from(document.querySelectorAll("#clean-list input[type=checkbox]:checked"))
    .map((c) => cleanItems[Number(c.dataset.idx)]);
  if (!checked.length) { toast("先勾选要清理的项"); return; }
  const btn = $("#btn-clean-prune");
  const reset = () => {
    pruneArmed = false;
    clearTimeout(pruneTimer);
    btn.textContent = "清理勾选项";
  };
  // 删除是不可逆的：第一次点击只上膛，第二次才真删
  if (!pruneArmed) {
    pruneArmed = true;
    btn.textContent = `确认删除 ${checked.length} 项？`;
    toast("只删暂存残留，不动原始压缩包；再点一次确认");
    clearTimeout(pruneTimer);
    pruneTimer = setTimeout(reset, 4000);
    return;
  }
  reset();
  const allowUnsafe = checked.some((i) => !i.safe);
  try {
    const res = await invoke("cleanup_prune", {
      allowUnsafe,
      paths: checked.map((i) => i.path),
    });
    toast(`已释放 ${fmtBytes(res.freed)}` + (res.errors && res.errors.length ? `，${res.errors.length} 项被跳过` : ""));
    scanClean();
  } catch (e) { toast(String(e)); }
}

// ---------------- 弹层入口 ----------------
function openVault() {
  $("#modal-vault").classList.remove("hidden");
  loadVault();
}

function openClean() {
  $("#modal-clean").classList.remove("hidden");
  scanClean();
}

// ---------------- 右键小窗模式 ----------------
// 进度不是「一条百分比」：一个包拆成 5 步，进度 = 已完成步骤的权重 + 当前步骤内的比例。
// 7z 只给解压阶段的百分比，探测/试密码/整理阶段没有数字，用流动条纹表示「在跑，只是算不出比例」。
const QUICK_STAGE_TEXT = ["正在读取压缩包信息", "正在查找密码", "正在解压", "正在整理输出", "完成"];
// 每一步在总进度里占据的区间（百分比）
const QUICK_STAGE_START = [0, 8, 25, 90, 100];
const QUICK_STAGE_END = [8, 25, 90, 100, 100];

let quickMode = false;
let quickOut = null;
let quickDest = null;
let quickClosing = false;
const quickTasks = new Map();
let quickFailures = [];

let quickRunning = false;
let quickBeganAt = 0;
let quickLastEvent = 0;
let quickLastPct = 0;
let quickTopTotal = 0;
let quickTopStarted = 0;
let quickDoneTop = 0;
let quickCur = null;
let quickTickTimer = null;
let quickHover = false;
let quickCloseTimer = null;
let quickLastError = "";

function fmtElapsed(sec) {
  const s = Math.max(0, sec || 0);
  if (s < 60) return s.toFixed(1) + " 秒";
  return `${Math.floor(s / 60)} 分 ${String(Math.round(s % 60)).padStart(2, "0")} 秒`;
}

function closeQuick() {
  if (quickClosing) return;
  quickClosing = true;
  clearTimeout(quickCloseTimer);
  if (quickTickTimer) { clearInterval(quickTickTimer); quickTickTimer = null; }
  invoke("close_window").catch(() => {});
}

/// 成功收尾后自动关窗；鼠标还停在上面就往后拖，别在用户眼皮底下消失
function scheduleQuickClose(ms) {
  clearTimeout(quickCloseTimer);
  quickCloseTimer = setTimeout(() => {
    if (quickHover) { scheduleQuickClose(1200); return; }
    closeQuick();
  }, ms);
}

function showQuickControls() {
  const hasOut = !!quickOut;
  $("#quick-open").classList.toggle("hidden", !hasOut);
  $("#quick-foot").classList.toggle("hidden", !hasOut);
}

function showQuickPassword(note) {
  if (note) $("#quick-note").textContent = note;
  $("#quick-pwd").classList.remove("hidden");
  // 密码框和底部按钮同时出现会把小窗撑开，密码优先
  $("#quick-foot").classList.add("hidden");
  setTimeout(() => $("#quick-pwd-input").focus(), 0);
}

function quickTask(id, archive, depth) {
  let t = quickTasks.get(id);
  if (!t) {
    t = { id, archive: archive || "", depth: depth || 0, stage: 0, frac: 0, failed: false };
    quickTasks.set(id, t);
  }
  if (archive) t.archive = archive;
  if (depth != null) t.depth = depth;
  return t;
}

/// 步骤只前进不后退：乱序或重试都不会把步骤条拽回去
function quickStageTo(t, stage, frac) {
  if (!t) return;
  if (stage > t.stage) {
    t.stage = stage;
    t.frac = frac || 0;
  } else if (stage === t.stage && typeof frac === "number" && frac > (t.frac || 0)) {
    t.frac = frac;
  }
}

function quickTaskPct(t) {
  if (!t) return 0;
  if (t.stage >= 4) return 100;
  const a = QUICK_STAGE_START[t.stage];
  const b = QUICK_STAGE_END[t.stage];
  const f = Math.max(0, Math.min(1, t.frac || 0));
  return a + (b - a) * f;
}

/// 多包：已完成包数 + 当前包比例；收尾（内层包、改名）时压到 99%，不谎报 100
function quickOverall() {
  const total = Math.max(1, quickTopTotal, quickTopStarted);
  const cur = quickCur;
  let curFrac = 0;
  if (cur && cur.depth === 0 && cur.stage < 4) curFrac = quickTaskPct(cur) / 100;
  let pct = ((quickDoneTop + curFrac) / total) * 100;
  if (quickRunning && pct > 99) pct = 99;
  quickLastPct = Math.max(quickLastPct, pct);
  return quickLastPct;
}

function quickRender() {
  const t = quickCur;
  const stage = t ? t.stage : 0;
  const failed = !!(t && t.failed);

  const items = $("#quick-steps").children;
  for (let i = 0; i < items.length; i++) {
    let cls = "qstep";
    if (failed && i === stage) cls += " bad";
    else if (!failed && t && t.warn && i === stage) cls += " warn";
    else if (stage >= 4 || i < stage) cls += " done";
    else if (i === stage) cls += " active";
    items[i].className = cls;
  }

  const pct = quickOverall();
  const fill = $("#quick-fill");
  const running = quickRunning && !failed;
  const warn = !!(t && t.warn) && !failed;
  const doneAll = !quickRunning && !failed && !warn && quickLastPct >= 99.5;
  fill.style.width = pct.toFixed(1) + "%";
  // 解压阶段有真实百分比；其余阶段没有，用条纹动画表示仍在推进
  fill.classList.toggle("busy", running && stage !== 2);
  fill.classList.toggle("done", doneAll);
  fill.classList.toggle("warn", !running && warn);
  fill.classList.toggle("bad", !running && failed);

  const percent = $("#quick-percent");
  // 数字跟着失败走：条停在多少，右边就写多少，两处对得上
  percent.classList.toggle("bad", !running && failed);
  // 没话可说时至少交代一句解到哪，别留一行空白
  const note = $("#quick-note");
  if (running && !note.textContent.trim() && quickDest) {
    note.textContent = "输出到 " + quickDest;
  }
  if (!quickRunning && !failed && quickLastPct >= 99.5) percent.textContent = "100%";
  else if (!failed && t && t.stage >= 3) percent.textContent = "收尾中";
  else percent.textContent = Math.round(pct) + "%";
}

/// 按实际内容量窗口高度：不预留下半屏空白，密码框 / 底部按钮出现时才长高
let quickFitH = 0;
function quickFit() {
  const body = document.getElementById("quick-body");
  const head = document.querySelector(".quick-head");
  const foot = document.getElementById("quick-foot");
  if (!body || !head) return;
  const cs = getComputedStyle(body);
  const gap = parseFloat(cs.rowGap) || 0;
  const pad = (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
  let h = 0;
  let n = 0;
  for (const el of body.children) {
    if (el.classList.contains("hidden")) continue;
    h += el.offsetHeight;
    n++;
  }
  const bodyH = pad + h + Math.max(0, n - 1) * gap;
  const footH = foot && !foot.classList.contains("hidden") ? foot.offsetHeight : 0;
  const rounded = Math.round((head.offsetHeight + bodyH + footH) / 2) * 2;
  if (Math.abs(rounded - quickFitH) < 2) return;
  quickFitH = rounded;
  invoke("resize_quick", { height: rounded }).catch(() => {});
}

/// 250ms 一次：哪怕没有新事件，用时也在走——这是「没卡死」最直接的证据
function quickTick() {
  if (!quickBeganAt) return;
  $("#quick-elapsed").textContent = fmtElapsed((Date.now() - quickBeganAt) / 1000);
  if (!quickRunning) return;
  if (Date.now() - quickLastEvent > 6000) {
    const stage = quickCur ? quickCur.stage : 0;
    $("#quick-status").textContent = (QUICK_STAGE_TEXT[stage] || "处理中") + " · 仍在进行";
  }
}

function quickMeta(ev, nested) {
  const bits = [];
  if (ev.format) bits.push(ev.format);
  if (ev.archiveSize) bits.push(fmtBytes(ev.archiveSize));
  if (ev.total) bits.push("解压后 " + fmtBytes(ev.total));
  if (ev.files != null) bits.push(ev.files + " 个文件");
  if (ev.volumes > 1) bits.push(ev.volumes + " 卷");
  if (ev.encrypted) bits.push("加密");
  const text = bits.join(" · ") || "正在读取压缩包…";
  $("#quick-meta").textContent = (nested ? "内层 · " : "") + text;
}

/// 把内核的工程话术翻成人话；返回 null 表示纯技术细节，不上界面（只留在 ui.log 思路里）
function quickParsePhase(msg) {
  let m;
  if ((m = msg.match(/正在跳过视频头.*?(\d+)\s*%/))) {
    return { stage: 0, frac: +m[1] / 100, status: "正在定位视频里的内嵌包", note: `正在从视频中定位内嵌压缩包 ${m[1]}%` };
  }
  if (/空密码通过|无需密码/.test(msg)) {
    return { stage: 2, frac: 0, status: "无需密码，开始解压", note: "" };
  }
  if ((m = msg.match(/正在试候选密码\s*(\d+)\s*\/\s*(\d+)/))) {
    return {
      stage: 1,
      frac: +m[1] / Math.max(1, +m[2]),
      status: `正在尝试第 ${m[1]}/${m[2]} 个密码`,
      note: "密码来自密码库、文件名与历史记录，逐个校验",
    };
  }
  if (/命中|校验通过|密码正确/.test(msg)) {
    return { stage: 2, frac: 0, status: "密码正确，开始解压", note: "" };
  }
  if ((m = msg.match(/(\d+)\s*个候选/))) {
    return {
      stage: 1,
      frac: 0,
      status: "正在查找密码",
      note: `正在逐个校验 ${m[1]} 个已记录的候选密码`,
    };
  }
  if ((m = msg.match(/内层\s*7z\s*直解完成[，,]?\s*(\d+)\s*个文件/))) {
    return { stage: 3, frac: 0, status: "正在整理输出", note: `内层包已直接解出 ${m[1]} 个文件` };
  }
  if (/直解完成/.test(msg)) {
    return { stage: 3, frac: 0, status: "正在整理输出", note: "内层包已解出" };
  }
  if (/已识别视频内嵌|已跳过视频头/.test(msg)) {
    return { stage: 2, frac: 0, status: "已识别内嵌包，开始解压", note: "" };
  }
  if (/回退 7z|不支持|结构未完全识别|快筛失败/.test(msg)) {
    return null;
  }
  if (/解压|解密/.test(msg)) {
    return { stage: 2, frac: 0 };
  }
  return null;
}

function updateQuick(ev) {
  const fill = $("#quick-fill");
  const status = $("#quick-status");
  const note = $("#quick-note");
  quickLastEvent = Date.now();

  if (ev.kind === "summary") { quickFinish(ev); return; }

  if (ev.kind === "warning") {
    note.textContent = String(ev.message || "有分卷缺失，已跳过").replace(/\s+/g, " ").slice(0, 140);
    return;
  }
  if (ev.kind === "renamed") {
    note.textContent = `修正了 ${ev.count} 个乱码文件名` + (ev.encoding ? `（${ev.encoding}）` : "");
    quickCur = quickTask(ev.taskId);
    quickStageTo(quickCur, 3);
    status.className = "";
    status.textContent = "正在整理输出";
    quickRender();
    return;
  }
  if (ev.kind === "nested") {
    note.textContent = `内层还有压缩包：${baseName(ev.archive || "")}，接着解`;
    quickCur = quickTask(ev.taskId);
    quickStageTo(quickCur, 3);
    quickRender();
    return;
  }
  if (ev.taskId == null) return;

  const t = quickTask(ev.taskId, ev.archive, ev.depth);

  switch (ev.kind) {
    case "started": {
      quickRunning = true;
      if (!quickBeganAt) quickBeganAt = Date.now();
      t.stage = 0;
      t.frac = 0;
      t.failed = false;
      t.warn = false;
      quickCur = t;
      status.className = "";
      status.textContent = "正在读取压缩包信息";
      note.textContent = "";
      $("#quick-pwd").classList.add("hidden");
      $("#quick-open").classList.add("hidden");
      $("#quick-foot").classList.add("hidden");
      if (t.depth === 0) {
        quickTopStarted++;
        $("#quick-name").textContent = baseName(t.archive) || "解压中…";
        $("#quick-count").textContent = quickTopTotal > 1 ? `第 ${quickTopStarted}/${quickTopTotal} 个包` : "";
        $("#quick-meta").textContent = "正在读取压缩包…";
      } else {
        $("#quick-count").textContent = `内层 · 第 ${t.depth + 1} 层`;
        $("#quick-meta").textContent = `内层包：${baseName(t.archive)}`;
      }
      quickFit();
      break;
    }
    case "info": {
      quickStageTo(t, ev.encrypted ? 1 : 2);
      quickMeta(ev, t.depth > 0);
      status.className = "";
      status.textContent = ev.encrypted ? "压缩包已加密，开始查找密码" : "开始解压";
      break;
    }
    case "phase": {
      const info = quickParsePhase(ev.message || "");
      // 内核给了结构化阶段就优先用：文案只负责说人话，步骤由 stage 决定
      const stage = typeof ev.stage === "number" ? ev.stage : info ? info.stage : null;
      const frac = typeof ev.frac === "number" ? ev.frac : info ? info.frac : 0;
      if (stage != null) quickStageTo(t, stage, frac);
      if (info) {
        if (info.status) {
          status.className = "";
          status.textContent = info.status;
        }
        if (info.note != null) note.textContent = info.note;
      }
      break;
    }
    case "progress": {
      const pct = Math.min(100, Math.max(0, ev.percent || 0));
      t.stage = 2;
      t.frac = Math.max(t.frac || 0, pct / 100);
      status.className = "";
      status.textContent = "正在解压";
      break;
    }
    case "done": {
      t.stage = 4;
      t.frac = 1;
      t.failed = false;
      t.warn = false;
      if (t.depth === 0) {
        quickDoneTop++;
        quickOut = ev.outDir || quickOut;
      }
      status.className = "ok";
      status.textContent = "完成";
      note.textContent = "→ " + (ev.outDir || "");
      quickFit();
      break;
    }
    case "skipped": {
      t.stage = 4;
      if (t.depth === 0) quickDoneTop++;
      status.className = "";
      status.textContent = "已跳过";
      note.textContent = ev.reason || "";
      break;
    }
    case "failed": {
      const raw = ev.reason || "失败";
      const isPwd = ev.needsPassword === true || /密码|password/i.test(raw);
      t.failed = !isPwd;
      t.warn = isPwd;
      quickCur = t;
      status.className = isPwd ? "warn" : "bad";
      status.textContent = isPwd ? "需要密码" : "失败";
      note.textContent = isPwd
        ? "压缩包已加密，自动尝试的密码都不对，请输入密码后解锁"
        : raw.replace(/\s+/g, " ").slice(0, 140);
      if (!isPwd) quickLastError = raw.replace(/\s+/g, " ").trim();
      if (isPwd) {
        if (t.archive && !quickFailures.some((f) => f.archive === t.archive)) {
          quickFailures.push({ archive: t.archive });
        }
        showQuickPassword();
      } else {
        if (!quickDoneTop) quickOut = null;
        showQuickControls();
      }
      quickFit();
      break;
    }
  }
  quickRender();
}

function quickFinish(ev) {
  busy = false;
  quickRunning = false;
  const fill = $("#quick-fill");
  const status = $("#quick-status");
  const percent = $("#quick-percent");
  const note = $("#quick-note");

  const elapsedSec = ev.elapsedMs
    ? ev.elapsedMs / 1000
    : (quickBeganAt ? (Date.now() - quickBeganAt) / 1000 : 0);
  $("#quick-elapsed").textContent = fmtElapsed(elapsedSec);
  quickBeganAt = 0;   // 结束后冻结用时，别让心跳把它改回墙上时钟

  const parts = [];
  if (ev.extracted) parts.push(`解压 ${ev.extracted} 个`);
  if (ev.needsPassword) parts.push(`待密码 ${ev.needsPassword} 个`);
  if (ev.failed) parts.push(`失败 ${ev.failed} 个`);
  if (ev.skipped) parts.push(`跳过 ${ev.skipped} 个`);
  const detail = parts.join("，") || "没有可处理的压缩包";

  if (ev.error) {
    if (quickCur) { quickCur.failed = true; quickCur.warn = false; }
    quickRender();
    percent.textContent = "—";
    status.className = "bad";
    status.textContent = "出错";
    note.textContent = String(ev.error).replace(/\s+/g, " ").slice(0, 160);
    showQuickControls();
    quickFit();
    return;
  }

  // 待密码：不是失败，停在这儿等用户输入，窗口不自动关
  if (ev.needsPassword) {
    if (quickCur) { quickCur.warn = true; quickCur.failed = false; }
    quickRender();
    percent.textContent = "—";
    status.className = "warn";
    status.textContent = "等待密码";
    note.textContent = ev.needsPassword > 1
      ? `${ev.needsPassword} 个包要密码，输入一次后继续`
      : "自动尝试的密码都不对，输入密码后继续";
    if (!quickFailures.length) {
      for (const t of quickTasks.values()) {
        if (t.archive) quickFailures.push({ archive: t.archive });
      }
    }
    showQuickPassword();
    quickFit();
    return;
  }

  if (!ev.failed) {
    if (quickCur) { quickCur.stage = 4; quickCur.failed = false; quickCur.warn = false; }
    quickLastPct = 100;
    quickRender();
    fill.style.width = "100%";
    percent.textContent = "100%";
    status.className = "ok";
    status.textContent = "全部完成";
    note.textContent = detail;
    $("#quick-count").textContent = quickTopTotal > 1 ? `${quickDoneTop}/${quickTopTotal} 个包` : "";
    $("#quick-pwd").classList.add("hidden");
    showQuickControls();
    quickFit();
    scheduleQuickClose(5000);
    return;
  }

  if (quickCur) { quickCur.failed = true; quickCur.warn = false; }
  quickRender();
  percent.classList.add("bad");
  percent.textContent = Math.round(quickLastPct) + "%";
  status.className = "bad";
  status.textContent = ev.extracted > 0 ? "部分失败" : "失败";
  note.textContent = quickLastError || detail;
  showQuickControls();
  quickFit();
}

function retryQuick(ev) {
  if (ev) ev.preventDefault();
  const pwd = $("#quick-pwd-input").value.trim();
  if (!pwd) return;
  const targets = quickFailures.map((f) => f.archive).filter(Boolean);
  if (!targets.length) return;
  $("#quick-pwd").classList.add("hidden");
  $("#quick-pwd-input").value = "";
  quickTasks.clear();
  quickFailures = [];
  quickOut = null;
  quickClosing = false;
  clearTimeout(quickCloseTimer);
  busy = false;
  start(targets, quickDest, pwd);
}

async function initQuick() {
  quickMode = true;
  document.body.classList.add("quick");
  $("#quick").classList.remove("hidden");
  $("#quick-open").onclick = () => {
    if (quickOut) invoke("reveal", { path: quickOut }).catch((e) => toast(String(e)));
  };
  document.addEventListener("keydown", (e) => {
    // 选择目录的浮层开着时，Esc 只关浮层，别把整个小窗关掉
    if (e.key === "Escape" && quickMode && $("#dirpick").classList.contains("hidden")) {
      // 解压中按 Esc（比如想取消密码输入）不能直接杀进程
      if (quickRunning) { toast("正在解压，完成后会自动关闭"); return; }
      closeQuick();
    }
  });
  $("#quick-pwd").onsubmit = retryQuick;
  // 鼠标悬停时不自动关窗，交给用户自己决定什么时候关
  $("#quick").addEventListener("mouseenter", () => { quickHover = true; });
  $("#quick").addEventListener("mouseleave", () => { quickHover = false; });
  if (quickTickTimer) clearInterval(quickTickTimer);
  quickTickTimer = setInterval(quickTick, 250);
  // 等窗口缩成小窗再显示，避免先闪出主界面
  await invoke("enter_quick").catch(() => {});
  quickFit();
}

async function revealWindow() {
  // 隐藏窗口里 requestAnimationFrame 可能不触发，用短定时器等一帧布局再显示
  await new Promise((resolve) => setTimeout(resolve, 40));
  await invoke("show_window").catch(() => {});
}

// ---------------- 绑定 ----------------
function initWindowControls() {
  let closeArmed = false;
  document.querySelectorAll("[data-win]").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const act = btn.dataset.win;
      if (act === "min") {
        invoke("win_minimize").catch(() => {});
      } else if (act === "max") {
        await invoke("win_toggle_max").catch(() => {});
        syncWinMax();
      } else if (busy && !closeArmed) {
        // 解压中误点关闭会中断任务并可能留下半成品：先提示，3 秒内再点才真关
        closeArmed = true;
        toast("正在解压，再点一次关闭将中断");
        setTimeout(() => { closeArmed = false; }, 3000);
      } else {
        invoke("close_window").catch(() => {});
      }
    });
  });
  syncWinMax();
}

function initWindowDrag() {
  if (!window.__TAURI__) return;
  const win = window.__TAURI__.webviewWindow.getCurrentWebviewWindow();
  const interactive = (t) => t.closest("button, a, input, select, textarea, .menu-wrap, .win-controls");
  document.querySelectorAll(".topbar, .quick-head").forEach((bar) => {
    bar.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 || e.isPrimary === false) return;
      if (interactive(e.target)) return;
      win.startDragging().catch(() => {});
    });
  });
}

async function syncWinMax() {
  const max = await invoke("win_is_max").catch(() => false);
  document.querySelectorAll(".win-max use").forEach((u) => {
    u.setAttribute("href", max ? "#i-restore" : "#i-max");
  });
}

function initUi() {
  initTheme();
  initWindowControls();
  initWindowDrag();

  $("#btn-files").onclick = () => pick(false);
  $("#btn-folder").onclick = () => pick(true);
  $("#btn-save-settings").onclick = saveSettings;

  $("#btn-pick-7z").onclick = async () => {
    try {
      const p = await invoke("pick_sevenzip");
      if (p) $("#set-sevenzip").value = p;
    } catch (e) { toast(String(e)); }
  };
  $("#btn-pick-workdir").onclick = async () => {
    try {
      const p = await invoke("pick_folder");
      if (p) $("#set-workdir").value = p;
    } catch (e) { toast(String(e)); }
  };
  $("#btn-cancel").onclick = async () => {
    try {
      await invoke("cancel_extract");
      toast("正在取消…");
    } catch (e) { toast(String(e)); }
  };

  // 「更多」菜单：把密码库/清理/设置收进一个入口
  const moreBtn = $("#btn-more");
  const moreMenu = $("#more-menu");
  const closeMore = () => {
    moreMenu.classList.add("hidden");
    moreBtn.setAttribute("aria-expanded", "false");
  };
  moreBtn.onclick = (e) => {
    e.stopPropagation();
    const open = moreMenu.classList.toggle("hidden");
    moreBtn.setAttribute("aria-expanded", open ? "false" : "true");
  };
  moreMenu.onclick = (e) => {
    const item = e.target.closest(".menu-item");
    if (!item) return;
    closeMore();
    const cmd = item.dataset.cmd;
    if (cmd === "vault") openVault();
    else if (cmd === "clean") openClean();
    else if (cmd === "settings") openSettings();
  };
  document.addEventListener("click", (e) => {
    if (!moreMenu.classList.contains("hidden") && !e.target.closest(".menu-wrap")) closeMore();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMore();
  });

  $("#btn-vault-refresh").onclick = loadVault;
  $("#vault-search").addEventListener("input", () => loadVault());
  $("#btn-vault-add").onclick = addVault;
  $("#btn-vault-export").onclick = exportVault;
  $("#btn-vault-import").onclick = importVault;
  const clearHitsBtn = $("#btn-vault-clear-hits");
  if (clearHitsBtn) clearHitsBtn.onclick = clearHits;
  $("#btn-clean-scan").onclick = scanClean;
  $("#btn-clean-prune").onclick = pruneClean;
  $("#btn-menu-install").onclick = async () => {
    try { toast(await invoke("install_menu")); } catch (e) { toast(String(e)); }
  };
  $("#btn-menu-remove").onclick = async () => {
    try { toast(await invoke("remove_menu")); } catch (e) { toast(String(e)); }
  };
  $("#btn-clear-2").onclick = clearTasks;
  $("#btn-open-workdir").onclick = () => {
    if (workdirForOpen) invoke("reveal", { path: workdirForOpen }).catch(() => {});
    else toast("还没有工作目录");
  };

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.onclick = () => btn.closest(".modal").classList.add("hidden");
  });
  document.querySelectorAll(".modal").forEach((m) => {
    m.addEventListener("click", (e) => { if (e.target === m) m.classList.add("hidden"); });
  });

  initDragDrop();
  initDirPicker();
  updateStats();
  updateTaskCount();
  renderDetail(null);

  // 启动时拉一次环境信息（顺带校验 7z）
  // 放到窗口显示之后：检测 7z 会起进程，别让它拖慢首帧

  // 右键菜单会带路径进来：小窗显示进度，正常完成自动关；
  // 「解压到指定目录」先弹目录选择
  Promise.all([
    invoke("startup_paths"),
    invoke("startup_pick_dir"),
    invoke("startup_quick"),
    invoke("startup_dest").catch(() => null),
  ])
    .then(async ([paths, needPick, quick, dest]) => {
      if (quick && paths && paths.length) {
        await initQuick();
        $("#quick-name").textContent = paths.length > 1 ? `${paths.length} 个压缩包` : baseName(paths[0]);
      }
      await revealWindow();
      if (!quickMode) invoke("get_settings").then(applyEnv).catch(() => {});
      if (!paths || !paths.length) return;
      if (dest) {
        // 右键「解压到上次目录」：直接开跑，不弹任何选择框
        start(paths, dest);
        return;
      }
      handleExternal(paths, needPick);
    })
    .catch(async () => { await revealWindow(); });

  // 已有实例在跑时，右键菜单新起的进程会把参数转发到这里，不必再等一次冷启动
  if (window.__TAURI__.event) {
    window.__TAURI__.event.listen("external-args", async () => {
      // 第二个实例转发过来时，主窗口可能是最小化的，先拉起来再处理
      await revealWindow();
      const ext = await invoke("take_external").catch(() => null);
      if (!ext || !ext.paths || !ext.paths.length) return;
      handleExternal(ext.paths, ext.pick);
    });
  }
}

function initDirPicker() {
  $("#dp-ok").onclick = () => confirmDir(dpCurrent);
  $("#dp-cancel").onclick = () => cancelDirPicker();
  $("#dp-close").onclick = () => cancelDirPicker();
  $("#dp-sys").onclick = pickWithSystemDialog;

  const showNewRow = (show) => {
    $("#dp-newrow").classList.toggle("hidden", !show);
    if (show) setTimeout(() => $("#dp-newname").focus(), 0);
  };
  $("#dp-new").onclick = () => showNewRow(true);
  $("#dp-newcancel").onclick = () => showNewRow(false);
  const createDir = async () => {
    const name = $("#dp-newname").value.trim();
    if (!name) return;
    try {
      const p = await invoke("create_dir", { parent: dpCurrent, name });
      $("#dp-newname").value = "";
      showNewRow(false);
      await loadDir(p);
      toast("已创建并进入新文件夹");
    } catch (e) { toast(String(e)); }
  };
  $("#dp-newok").onclick = createDir;
  $("#dp-newname").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      e.stopPropagation();
      createDir();
    } else if (e.key === "Escape") {
      // 只收起「新建」行，不要把整个目录选择器关掉
      e.stopPropagation();
      showNewRow(false);
    }
  });

  $("#dp-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      loadDir($("#dp-input").value.trim());
    } else if (e.key === "Escape") {
      cancelDirPicker();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !$("#dirpick").classList.contains("hidden")) cancelDirPicker();
  });
}

// 处理一批进来的文件（启动参数或第二个实例转发过来的）：先选目录（需要时）再开跑
async function handleExternal(paths, needPick) {
  if (busy) { toast("已有任务在跑，等它结束"); return; }
  if (needPick) {
    openDirPicker(paths);
    return;
  }
  start(paths);
}

// ---------------- 输出目录选择器 ----------------
// 自绘：只读一层目录，点开即用；系统对话框只留「用系统对话框」这个兜底入口
let dpPaths = [];
let dpCurrent = "";

async function openDirPicker(paths) {
  if (busy) { toast("已有任务在跑，等它结束"); return; }
  dpPaths = paths || [];
  // 小窗只有 600×310，先撑开；主界面本来够大，不动
  if (quickMode) await invoke("enter_picker").catch(() => {});
  $("#dirpick").classList.remove("hidden");
  const opts = await invoke("dest_options", { paths: dpPaths }).catch(() => []);
  renderDestChips(opts || []);
  await loadDir(null);
  $("#dp-list").scrollTop = 0;
}

async function hideDirPicker() {
  $("#dirpick").classList.add("hidden");
  if (quickMode) {
    await invoke("exit_picker").catch(() => {});
    quickFitH = 0;   // 目录选择器改过窗口尺寸，这里强制重算
    quickFit();
  }
}

// 取消选目录：小窗不能停在「正在启动…」上干等，给一句明确的状态
async function cancelDirPicker() {
  await hideDirPicker();
  if (quickMode) {
    $("#quick-status").className = "";
    $("#quick-status").textContent = "已取消";
    $("#quick-meta").textContent = "没有开始解压";
    showQuickControls();
  }
}

function renderDestChips(opts) {
  const box = $("#dp-chips");
  box.textContent = "";
  for (const o of opts) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "chip";
    chip.title = o.path;
    const label = document.createElement("b");
    label.textContent = o.label;
    const tail = document.createElement("span");
    tail.textContent = shortPath(o.path);
    chip.append(label, tail);
    chip.onclick = () => confirmDir(o.path);
    box.append(chip);
  }
  // 只有一个候选时不必让人多点一次
}

function shortPath(p) {
  const raw = String(p || "");
  const parts = raw.split(/[\\/]+/).filter(Boolean);
  if (parts.length <= 2) return raw;
  return parts[0] + "\\…\\" + parts[parts.length - 1];
}

function dirRow(cls, name, target) {
  const row = document.createElement("div");
  row.className = "dp-row " + cls;
  if (cls === "up") {
    row.textContent = "↑ " + name;
  } else {
    row.innerHTML = '<svg class="i"><use href="#i-folder"/></svg><span></span>';
    row.querySelector("span").textContent = name;
  }
  row.onclick = () => target();
  return row;
}

async function loadDir(path) {
  const listing = await invoke("list_dirs", { path: path || null }).catch(() => null);
  if (!listing) return;
  dpCurrent = listing.path || "";
  $("#dp-crumb").textContent = dpCurrent;
  $("#dp-input").value = dpCurrent;

  const list = $("#dp-list");
  list.textContent = "";
  const frag = document.createDocumentFragment();
  if (listing.parent) frag.append(dirRow("up", "上一级", () => loadDir(listing.parent)));
  for (const root of listing.roots || []) {
    frag.append(dirRow("drive", root, () => loadDir(root)));
  }
  for (const item of listing.items || []) {
    frag.append(dirRow("dir", item.name, () => loadDir(item.path)));
  }
  if (listing.error) {
    const tip = document.createElement("p");
    tip.className = "dp-empty";
    tip.textContent = listing.error;
    frag.append(tip);
  } else if (!(listing.items || []).length) {
    const tip = document.createElement("p");
    tip.className = "dp-empty";
    tip.textContent = "这个目录下没有子目录";
    frag.append(tip);
  }
  list.append(frag);
}

async function confirmDir(dir) {
  if (!dir) return;
  const paths = dpPaths;
  await hideDirPicker();
  start(paths, dir);
}

async function pickWithSystemDialog() {
  const dest = await invoke("pick_folder").catch(() => null);
  await hideDirPicker();
  if (dest) start(dpPaths, dest);
}

document.addEventListener("DOMContentLoaded", initUi);
