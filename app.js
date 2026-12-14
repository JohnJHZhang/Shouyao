/* =========================================================================
 * 守钥 · Shouyao  app.js   主程序逻辑  v3.1.0
 *   - 内置加密数据库 (localStorage 持久化)
 *   - 锁定 / 解锁 (PBKDF2 派生主密钥)
 *   - 密码库 CRUD + 密码强度检测 + 平台Logo + 同平台归并下拉
 *   - 随机密码生成器 / 用户名生成器
 *   - 许可证管理 / 快递收件人信息
 * ========================================================================= */
(function () {
  'use strict';
  const C = window.Crypto;
  const $ = id => document.getElementById(id);
  const APP_VERSION = 'v3.1.0';

  // 平台标识：macOS 标题栏需为交通灯预留左侧空间，修复 logo 被遮挡的重叠 BUG
  (function detectPlatform() {
    const ua = navigator.userAgent;
    const mac = /Macintosh|Mac OS X/i.test(ua);
    const win = /Windows/i.test(ua);
    document.body.classList.add(mac ? 'platform-mac' : win ? 'platform-win' : 'platform-mac');
  })();

  /* ---------------- 持久化键 ---------------- */
  const DB_KEY = 'securepass_db_v1';       // 密码条目(密文)
  const LIC_KEY = 'securepass_lic_v1';     // 许可证(密文)
  const EXP_KEY = 'securepass_exp_v1';     // 快递收件人(密文)
  const AUTH_KEY = 'securepass_auth_v1';   // 验证信息
  const CFG_KEY = 'securepass_cfg_v1';     // {defaultAlgo, categories}
  const CAT_KEY = 'securepass_cats_v1';    // 自定义分类 [{id,name}]
  const GUARD_KEY = 'securepass_guard_v1'; // 登录失败计数/锁定截止 {fails,until}

  /* ---------------- 运行时状态 ---------------- */
  let masterKey = null;
  let entries = [];     // 密码条目
  let licenses = [];    // 许可证
  let expresses = [];   // 快递收件人
  let cfg = { defaultAlgo: 'AES-256' };
  let categories = [];  // 自定义分类 [{id,name}]
  let currentCat = 'uncategorized'; // 当前密码库分类：uncategorized/company/personal/自定义id
  let editingId = null, editingLicId = null, editingExpId = null;
  let genType = 'random';
  let unStyle = 'nickname';
  let currentLogo = '';           // 编辑中的 logo dataURL
  let openGroups = {};            // 归并组展开状态 {platformLower:true}
  let multiMode = false;          // 密码库多选模式
  let selectedIds = new Set();    // 已勾选的条目 id
  let shownEntries = [];          // 当前列表中实际展示的条目（用于全选）

  /* =========================================================================
   * 工具
   * ========================================================================= */
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._t);
    t._t = setTimeout(() => t.classList.remove('show'), 1800);
  }
  async function copy(text) {
    if (!text) { toast('无内容可复制'); return; }
    try { await navigator.clipboard.writeText(text); toast('已复制到剪贴板'); }
    catch {
      const ta = document.createElement('textarea'); ta.value = text;
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      toast('已复制到剪贴板');
    }
  }
  function esc(s) {
    return (s || '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }
  function loadCfg() {
    try { cfg = Object.assign(cfg, JSON.parse(localStorage.getItem(CFG_KEY) || '{}')); } catch {}
    $('defaultAlgo').value = cfg.defaultAlgo;
  }
  function saveCfg() { localStorage.setItem(CFG_KEY, JSON.stringify(cfg)); }
  function loadCategories() {
    try { categories = JSON.parse(localStorage.getItem(CAT_KEY) || '[]'); } catch { categories = []; }
  }
  function saveCategories() { localStorage.setItem(CAT_KEY, JSON.stringify(categories)); }
  function catName(id) {
    if (id === 'uncategorized') return '未分类条目';
    if (id === 'company') return '公司';
    if (id === 'personal') return '个人';
    const c = categories.find(x => x.id === id);
    return c ? c.name : '未分类条目';
  }

  /* =========================================================================
   * 锁定 / 解锁
   * ========================================================================= */
  function isInitialized() { return !!localStorage.getItem(AUTH_KEY); }

  /* ---------------- 登录防暴力锁定 ---------------- */
  const MAX_FAILS = 3;             // 连续失败次数上限
  const LOCK_MINUTES = 10;         // 锁定时长（分钟）
  const LOCK_MS = LOCK_MINUTES * 60 * 1000;

  // 失败计数与锁定截止时间持久化在本地：即使重启应用也无法绕过锁定
  function getGuard() {
    let g = { fails: 0, until: 0 };
    try { g = Object.assign(g, JSON.parse(localStorage.getItem(GUARD_KEY) || '{}')); } catch {}
    return g;
  }
  function setGuard(g) { localStorage.setItem(GUARD_KEY, JSON.stringify(g)); }
  function remainingLockMs() {
    const g = getGuard();
    return g.until && g.until > Date.now() ? g.until - Date.now() : 0;
  }
  function isLockedOut() { return remainingLockMs() > 0; }

  function fmtCountdown(ms) {
    const total = Math.max(0, Math.ceil(ms / 1000));
    const m = Math.floor(total / 60), s = total % 60;
    return `${pad2(m)}:${pad2(s)}`;
  }

  // 开始/刷新倒计时显示
  let lockoutTimer = null;
  function startLockoutCountdown() {
    const total = LOCK_MS;
    const box = $('lockLockout'), cnt = $('lkCountdown'), bar = $('lkBar');
    if (!box) return;
    // 只在「初始化解锁」模式才需要展示密码输入，首次创建密码不锁
    $('lkFailCount').textContent = MAX_FAILS;
    box.style.display = 'flex';
    $('lockBox').classList.add('locked');
    $('lockInput').disabled = true;
    $('lockInput2').disabled = true;
    $('lockBtn').disabled = true;

    const tick = () => {
      const left = remainingLockMs();
      if (left <= 0) {
        clearInterval(lockoutTimer); lockoutTimer = null;
        box.style.display = 'none';
        $('lockBox').classList.remove('locked');
        $('lockInput').disabled = false;
        $('lockInput2').disabled = false;
        $('lockBtn').disabled = false;
        $('lockErr').textContent = '';
        setGuard({ fails: 0, until: 0 });
        $('lockHint').innerHTML = '锁定已解除，请重新输入密码';
        $('lockInput').value = '';
        $('lockInput').focus();
        return;
      }
      cnt.textContent = fmtCountdown(left);
      bar.style.width = Math.max(0, Math.min(100, (left / total) * 100)) + '%';
    };
    tick();
    clearInterval(lockoutTimer);
    lockoutTimer = setInterval(tick, 1000);
  }

  // 记录一次失败，返回剩余可尝试次数
  function recordFail() {
    const g = getGuard();
    g.fails = (g.fails || 0) + 1;
    if (g.fails >= MAX_FAILS) {
      g.until = Date.now() + LOCK_MS;
      setGuard(g);
      startLockoutCountdown();
      return 0;
    }
    setGuard(g);
    return MAX_FAILS - g.fails;
  }
  function clearFail() { setGuard({ fails: 0, until: 0 }); }

  function setupLockUI() {
    const initialized = isInitialized();
    $('lockBoxTitle').textContent = initialized ? '请输入解锁密码' : '首次使用 · 设置解锁密码';
    $('lockInput2').style.display = initialized ? 'none' : 'block';
    $('lockBtn').textContent = initialized ? '解锁' : '创建密码库';
    $('lockHint').innerHTML = initialized
      ? '数据已通过主密码加密，仅保存在本机'
      : '此密码用于加密整个密码库，请务必牢记<br>忘记后数据将无法恢复';
    $('lockInput').value = '';
    $('lockInput2').value = '';
    $('lockErr').textContent = '';
    $('lockLockout').style.display = 'none';

    // 若之前已触发锁定，重新进入时继续倒计时（重启也无法绕过）
    if (initialized && isLockedOut()) {
      startLockoutCountdown();
      return;
    }
    // 已初始化且有过失败记录时，提示剩余次数
    const g = getGuard();
    if (initialized && g.fails > 0 && g.fails < MAX_FAILS) {
      $('lockErrorWarn').textContent = `已失败 ${g.fails} 次，再失败 ${MAX_FAILS - g.fails} 次将锁定 ${LOCK_MINUTES} 分钟`;
    } else {
      $('lockErrorWarn').textContent = '';
    }
    setTimeout(() => $('lockInput').focus(), 100);
  }

  async function handleUnlock() {
    if (isInitialized() && isLockedOut()) { startLockoutCountdown(); return; }

    const pwd = $('lockInput').value;
    const err = $('lockErr');
    err.textContent = '';
    if (!pwd) { err.textContent = '请输入密码'; return; }

    if (!isInitialized()) {
      const pwd2 = $('lockInput2').value;
      if (pwd.length < 4) { err.textContent = '密码至少 4 位'; return; }
      if (pwd !== pwd2) { err.textContent = '两次输入不一致'; return; }
      const { keyBytes, saltB64 } = await C.deriveKey(pwd);
      masterKey = keyBytes;
      sessionPassword = pwd;   // 仅内存保留，供「复用主密码」导出使用
      const verifier = await C.encrypt('AES-256', 'SECUREPASS_OK', masterKey);
      localStorage.setItem(AUTH_KEY, JSON.stringify({ salt: saltB64, verifier }));
      entries = []; licenses = []; expresses = [];
      saveAll();
      clearFail();
      enterApp();
    } else {
      const auth = JSON.parse(localStorage.getItem(AUTH_KEY));
      const { keyBytes } = await C.deriveKey(pwd, auth.salt);
      try {
        const check = await C.decrypt(auth.verifier, keyBytes);
        if (check !== 'SECUREPASS_OK') throw new Error();
        masterKey = keyBytes;
        sessionPassword = pwd;   // 仅内存保留，供「复用主密码」导出使用
        clearFail();
        $('lockErrorWarn').textContent = '';
        loadAll();
        enterApp();
      } catch {
        const left = recordFail();
        if (left > 0) {
          err.textContent = '密码错误，请重试';
          $('lockErrorWarn').textContent = `已失败 ${getGuard().fails} 次，再失败 ${left} 次将锁定 ${LOCK_MINUTES} 分钟`;
          $('lockInput').value = '';
          $('lockInput').focus();
        } else {
          err.textContent = '';
          $('lockInput').value = '';
        }
      }
    }
  }

  function lockNow() {
    masterKey = null;
    sessionPassword = '';
    entries = []; licenses = []; expresses = [];
    $('app').classList.remove('show');
    $('lockScreen').style.display = 'flex';
    setupLockUI();
  }

  function enterApp() {
    $('lockScreen').style.display = 'none';
    $('app').classList.add('show');
    loadCfg();
    loadCategories();
    renderCategoryMenu();
    renderVault();
    renderLicenses();
    renderExpresses();
    autoCheckUpdate();   // 解锁后延迟检查一次版本更新（静默，失败不打扰）
  }

  /* =========================================================================
   * 内置数据库
   * ========================================================================= */
  function saveDB()  { localStorage.setItem(DB_KEY,  JSON.stringify(entries)); }
  function saveLic() { localStorage.setItem(LIC_KEY, JSON.stringify(licenses)); }
  function saveExp() { localStorage.setItem(EXP_KEY, JSON.stringify(expresses)); }
  function saveAll() { saveDB(); saveLic(); saveExp(); }
  function loadAll() {
    try { entries   = JSON.parse(localStorage.getItem(DB_KEY)  || '[]'); } catch { entries = []; }
    try { licenses  = JSON.parse(localStorage.getItem(LIC_KEY) || '[]'); } catch { licenses = []; }
    try { expresses = JSON.parse(localStorage.getItem(EXP_KEY) || '[]'); } catch { expresses = []; }
  }

  // 各类型敏感字段（logo 不加密，明文存 dataURL）
  const F_PWD = ['account', 'password', 'email', 'phone', 'note'];
  const F_LIC = ['apikey', 'token', 'code', 'expire', 'note'];
  const F_EXP = ['name', 'phone', 'region', 'address', 'tag', 'note'];

  async function encGeneric(raw, fields, algo, extra) {
    const e = { id: raw.id, platform: raw.platform || '', algo, updated: Date.now() };
    Object.assign(e, extra || {});
    for (const f of fields) e[f] = raw[f] ? await C.encrypt(algo, raw[f], masterKey) : '';
    return e;
  }
  async function decGeneric(e, fields, key) {
    const raw = { id: e.id, platform: e.platform || '', algo: e.algo, updated: e.updated, logo: e.logo || '' };
    // category 属于分类元数据，明文存储
    if (e.category) raw.category = e.category;
    for (const f of fields) raw[f] = e[f] ? await C.decrypt(e[f], key || masterKey) : '';
    return raw;
  }

  /* =========================================================================
   * 密码库渲染（同平台归并 + Logo + 下拉）
   * ========================================================================= */
  function platKey(p) { return (p || '').trim().toLowerCase(); }

  /* ---------------- 密码库分类菜单 ---------------- */
  function renderCategoryMenu() {
    const wrap = $('customCatList');
    if (!wrap) return;
    wrap.innerHTML = categories.map(c => `
      <div class="vault-sub" data-cat="${esc(c.id)}" title="右键重命名 / 删除">
        <span class="dot">&#127991;</span>${esc(c.name)}
        <span class="cat-count" data-count="${esc(c.id)}">0</span>
      </div>`).join('');
    // 绑定自定义分类点击
    wrap.querySelectorAll('.vault-sub').forEach(sub => {
      sub.onclick = () => switchCategory(sub.dataset.cat);
      sub.oncontextmenu = e => {
        e.preventDefault();
        const c = categories.find(x => x.id === sub.dataset.cat);
        if (!c) return;
        const act = prompt(`分类「${c.name}」\n输入新名称可重命名；输入 DEL 删除该分类（条目将移入未分类）：`, c.name);
        if (act === null) return;
        if (act.trim().toUpperCase() === 'DEL') {
          if (!confirm(`确定删除分类「${c.name}」？`)) return;
          categories = categories.filter(x => x.id !== c.id);
          if (currentCat === c.id) currentCat = 'uncategorized';
          if (masterKey) {
            (async () => {
              for (const en of entries) {
                if (en.category === c.id) delete en.category;
              }
              saveDB();
              renderCategoryMenu(); renderVault();
            })();
          }
        } else if (act.trim() && act.trim() !== c.name) {
          c.name = act.trim();
          saveCategories(); renderCategoryMenu();
        }
      };
    });
    // 绑定内置分类点击（全部由顶层「密码库」承载，二级菜单只列具体分类）
    document.querySelectorAll('.vault-sub[data-cat="uncategorized"], .vault-sub[data-cat="company"], .vault-sub[data-cat="personal"]')
      .forEach(sub => { sub.onclick = () => switchCategory(sub.dataset.cat); });
    updateCategoryCounts();
  }

  function updateCategoryCounts() {
    const counts = { all: entries.length, uncategorized: 0, company: 0, personal: 0 };
    entries.forEach(e => {
      // 无 category 字段视为未分类
      const c = e.category || 'uncategorized';
      counts[c] = (counts[c] || 0) + 1;
    });
    const map = { uncategorized: 'catUncatCount', company: 'catCompanyCount', personal: 'catPersonalCount' };
    Object.keys(map).forEach(k => { const el = $(map[k]); if (el) el.textContent = counts[k] || 0; });
    document.querySelectorAll('#customCatList [data-count]').forEach(el => {
      el.textContent = counts[el.getAttribute('data-count')] || 0;
    });
  }

  function switchCategory(cat) {
    currentCat = cat;
    document.querySelectorAll('.vault-sub[data-cat]').forEach(s => s.classList.toggle('active', s.dataset.cat === cat));
    const title = catName(cat);
    $('vaultTitle').textContent = '密码库 · ' + title;
    $('vaultSub').textContent = '当前分类：' + title + '　·　所有字段以密文形式存储于内置加密数据库';
    renderVault();
  }

  function addCategory(switchTo) {
    const name = prompt('请输入新分类名称：');
    if (!name || !name.trim()) return null;
    const n = name.trim();
    if (['company', 'personal'].includes(n) || categories.some(c => c.name === n)) { toast('该分类已存在'); return null; }
    const c = { id: 'c_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6), name: n };
    categories.push(c);
    saveCategories();
    renderCategoryMenu();
    refreshCategoryOptions(c.id);
    if (switchTo !== false) switchCategory(c.id);
    toast('已创建分类「' + n + '」');
    return c;
  }

  function refreshCategoryOptions(selected) {
    const sel = $('f_category');
    if (!sel) return;
    sel.innerHTML = `<option value="uncategorized">未分类条目</option><option value="company">公司</option><option value="personal">个人</option>` +
      categories.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
    if (selected) sel.value = selected;
  }

  function logoHtml(raw, big) {
    const letter = (raw.platform || '?').trim().charAt(0).toUpperCase() || '?';
    if (raw.logo) return `<img src="${raw.logo}" alt="">`;
    return letter;
  }

  async function renderVault() {
    const list = $('vaultList');
    const kw = $('searchInput').value.trim().toLowerCase();
    const algoF = $('algoFilter').value;
    list.innerHTML = '';

    const decoded = [];
    for (const e of entries) decoded.push(await decGeneric(e, F_PWD));

    // 填充平台 datalist
    const platSet = [...new Set(decoded.map(r => r.platform).filter(Boolean))];
    $('platformList').innerHTML = platSet.map(p => `<option value="${esc(p)}">`).join('');

    let shown = decoded.filter(r => {
      // 分类筛选（无 category 字段的旧数据归入「未分类条目」）
      const c = r.category || 'uncategorized';
      if (c !== currentCat) return false;
      if (algoF && r.algo !== algoF && !(algoF === 'SM4' && r.algo === 'SM1')) return false;
      if (!kw) return true;
      return [r.platform, r.account, r.email, r.phone, r.note]
        .some(v => (v || '').toLowerCase().includes(kw));
    });
    updateCategoryCounts();

    // 记录当前列表实际展示的条目，供「全选」使用
    shownEntries = shown;
    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${entries.length === 0 ? '还没有密码条目，点击右上角「新增条目」开始' : '没有匹配的结果'}</p></div>`;
      updateBatchBar();
      renderBatchMenu();
      return;
    }

    // 按平台归并
    const groups = {};
    for (const r of shown) {
      const k = platKey(r.platform);
      (groups[k] = groups[k] || []).push(r);
    }
    // 组排序：按组内最新更新时间
    const groupArr = Object.keys(groups).map(k => {
      const items = groups[k].sort((a, b) => b.updated - a.updated);
      return { key: k, items, latest: items[0].updated };
    }).sort((a, b) => b.latest - a.latest);

    for (const g of groupArr) {
      if (g.items.length === 1) {
        list.appendChild(singleCard(g.items[0]));
      } else {
        list.appendChild(groupCard(g));
      }
    }

    updateBatchBar();
    renderBatchMenu();
  }

  function metaOf(r) {
    const parts = [];
    if (r.account) parts.push(`账号 ${esc(r.account)}`);
    if (r.email) parts.push(`&#9993; ${esc(r.email)}`);
    if (r.phone) parts.push(`&#128241; ${esc(r.phone)}`);
    return parts.join('') || '<span style="color:#9aa5b1">无账号信息</span>';
  }
  function algoLabel(a) { return a === 'SM1' ? 'SM1→SM4' : a; }

  function singleCard(r) {
    const st = C.checkStrength(r.password || '');
    const card = document.createElement('div');
    const on = selectedIds.has(r.id);
    card.className = 'vault-card' + (multiMode ? ' selectable' : '') + (on ? ' selected' : '');
    card.dataset.id = r.id;
    card.innerHTML = `
      <div class="card-check" title="选择此条目">
        <input type="checkbox" data-pick="${r.id}"${on ? ' checked' : ''}>
      </div>
      <div class="vault-ico">${logoHtml(r)}</div>
      <div class="vault-main">
        <div class="t">${esc(r.platform)}<span class="algo-tag">${algoLabel(r.algo)}</span></div>
        <div class="m">${metaOf(r)}</div>
        <div class="strength-bar" style="max-width:180px"><i style="width:${st.percent}%;background:${st.color}"></i></div>
      </div>
      <div class="vault-actions">
        <button class="icon-btn" data-act="copy" title="复制密码">&#128203;</button>
        <button class="icon-btn" data-act="view" title="查看详情">&#128065;</button>
        <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
        <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
      </div>`;
    card.querySelector('[data-act=copy]').onclick = e => { e.stopPropagation(); copy(r.password || ''); };
    card.querySelector('[data-act=view]').onclick = e => { e.stopPropagation(); showPwdView(r); };
    card.querySelector('[data-act=edit]').onclick = e => { e.stopPropagation(); openEntry(r.id); };
    card.querySelector('[data-act=del]').onclick = e => { e.stopPropagation(); delEntry(r.id, r.platform); };
    bindCardPick(card, r.id);
    return card;
  }

  function groupCard(g) {
    const head = g.items[0];
    const card = document.createElement('div');
    // 组内是否有任何一条被选中 → 组头复选框显示半选
    const pickedCount = g.items.filter(r => selectedIds.has(r.id)).length;
    card.className = 'vault-card grouped' + (openGroups[g.key] ? ' open' : '') + (multiMode ? ' selectable' : '');
    const childrenHtml = g.items.map(r => {
      const on = selectedIds.has(r.id);
      return `<div class="group-child${on ? ' selected' : ''}" data-id="${r.id}">
        <div class="card-check" title="选择此条目">
          <input type="checkbox" data-pick="${r.id}"${on ? ' checked' : ''}>
        </div>
        <div class="vault-ico" style="width:32px;height:32px;flex:0 0 32px;font-size:14px;border-radius:9px">${logoHtml(r)}</div>
        <div class="cc-main">
          <div class="cc-t">${esc(r.account || r.email || '（无账号）')} <span class="algo-tag">${algoLabel(r.algo)}</span></div>
          <div class="cc-m">${r.email ? '&#9993; ' + esc(r.email) : ''} ${r.phone ? '&#128241; ' + esc(r.phone) : ''}</div>
        </div>
        <div class="vault-actions">
          <button class="icon-btn" data-cact="copy" title="复制密码">&#128203;</button>
          <button class="icon-btn" data-cact="view" title="查看详情">&#128065;</button>
          <button class="icon-btn" data-cact="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-cact="del" title="删除">&#128465;</button>
        </div>
      </div>`;
    }).join('');
    card.innerHTML = `
      <div class="card-check" title="选择该平台全部账号">
        <input type="checkbox" data-pick-group="${esc(g.key)}"${pickedCount === g.items.length && pickedCount > 0 ? ' checked' : ''}>
      </div>
      <div class="vault-ico">${logoHtml(head)}</div>
      <div class="vault-main">
        <div class="t">${esc(head.platform)}<span class="group-badge">${g.items.length} 个账号</span></div>
        <div class="m">点击右侧展开查看该平台全部账号</div>
      </div>
      <div class="group-toggle"><span>展开</span><span class="chev">&#9662;</span></div>
      <div class="group-children">${childrenHtml}</div>`;

    // 组头复选框半选状态
    const groupBox = card.querySelector('[data-pick-group]');
    if (groupBox) {
      groupBox.indeterminate = pickedCount > 0 && pickedCount < g.items.length;
      groupBox.onclick = e => {
        e.stopPropagation();
        const target = !(pickedCount === g.items.length);
        g.items.forEach(r => target ? selectedIds.add(r.id) : selectedIds.delete(r.id));
        renderVault();
        updateBatchBar();
      };
    }

    const toggle = () => {
      card.classList.toggle('open');
      openGroups[g.key] = card.classList.contains('open');
      card.querySelector('.group-toggle span').textContent = openGroups[g.key] ? '收起' : '展开';
    };
    card.querySelector('.group-toggle').onclick = e => { e.stopPropagation(); toggle(); };
    card.querySelector('.vault-main').onclick = e => { e.stopPropagation(); toggle(); };

    card.querySelectorAll('.group-child').forEach(ch => {
      const id = ch.getAttribute('data-id');
      const r = g.items.find(x => x.id === id);
      ch.querySelector('[data-cact=copy]').onclick = e => { e.stopPropagation(); copy(r.password || ''); };
      ch.querySelector('[data-cact=view]').onclick = e => { e.stopPropagation(); showPwdView(r); };
      ch.querySelector('[data-cact=edit]').onclick = e => { e.stopPropagation(); openEntry(r.id); };
      ch.querySelector('[data-cact=del]').onclick = e => { e.stopPropagation(); delEntry(r.id, r.platform); };
      bindCardPick(ch, r.id);
    });
    return card;
  }

  /* ---------------- 多选：卡片选择绑定 ---------------- */
  function bindCardPick(card, id) {
    const box = card.querySelector(`[data-pick="${id}"]`);
    if (!box) return;
    // 复选框：直接切换，阻止冒泡避免与卡片点击重复处理
    box.onclick = e => { e.stopPropagation(); togglePick(id, box.checked); };
    // 复选框外层区域（点击小方块外围也能选中）
    const wrap = box.closest('.card-check');
    if (wrap) wrap.onclick = e => {
      e.stopPropagation();
      if (e.target === box) return;      // 点到 input 本身交给 box.onclick
      togglePick(id, !selectedIds.has(id));
    };
    // 多选模式下点击卡片空白处也可切换选中
    card.addEventListener('click', e => {
      if (!multiMode) return;
      if (e.target.closest('button, .card-check, input')) return;  // 交给各自处理器
      togglePick(id, !selectedIds.has(id));
    });
  }

  function togglePick(id, on) {
    if (on) selectedIds.add(id); else selectedIds.delete(id);
    // 就地更新视觉状态，避免整表重绘导致滚动位置跳动
    document.querySelectorAll(`[data-pick="${id}"]`).forEach(b => {
      b.checked = on;
      const wrap = b.closest('.group-child') || b.closest('.vault-card');
      if (wrap) wrap.classList.toggle('selected', on);
    });
    syncGroupHeadBoxes();
    updateBatchBar();
  }

  // 同步「平台归并组」组头复选框的选中/半选状态
  function syncGroupHeadBoxes() {
    document.querySelectorAll('[data-pick-group]').forEach(gb => {
      const card = gb.closest('.vault-card');
      if (!card) return;
      const boxes = [...card.querySelectorAll('.group-child [data-pick]')];
      if (!boxes.length) return;
      const total = boxes.length;
      const on = boxes.filter(b => b.checked).length;
      gb.checked = on === total && total > 0;
      gb.indeterminate = on > 0 && on < total;
      card.classList.toggle('selected', on === total && total > 0);
    });
  }

  function updateBatchBar() {
    const bar = $('batchBar');
    if (!bar) return;
    bar.classList.toggle('show', multiMode);
    $('multiBtn').classList.toggle('active', multiMode);
    $('multiBtn').innerHTML = multiMode ? '&#10005; 取消多选' : '&#9745; 多选';

    const total = shownEntries.length;
    const picked = shownEntries.filter(r => selectedIds.has(r.id)).length;
    $('batchCount').textContent = `已选 ${picked} / ${total} 项`;

    const all = $('batchSelectAll');
    all.checked = total > 0 && picked === total;
    all.indeterminate = picked > 0 && picked < total;
    all.disabled = total === 0;

    $('batchMoveBtn').disabled = picked === 0;
    $('batchDeleteBtn').disabled = picked === 0;
  }

  /* ---------------- 多选：批量移动分类 ---------------- */
  function renderBatchMenu() {
    const menu = $('batchMenu');
    if (!menu) return;
    const opts = [
      { id: 'uncategorized', name: '未分类条目', icon: '&#128193;' },
      { id: 'company', name: '公司', icon: '&#127970;' },
      { id: 'personal', name: '个人', icon: '&#127968;' }
    ].concat(categories.map(c => ({ id: c.id, name: c.name, icon: '&#127991;' })));
    menu.innerHTML = opts.map(o =>
      `<div class="batch-menu-item" data-to="${esc(o.id)}"><span>${o.icon}</span>${esc(o.name)}</div>`
    ).join('') + `<div class="batch-menu-item new" data-new="1"><span>&#43;</span>新建分类并移入</div>`;

    menu.querySelectorAll('[data-to]').forEach(it => {
      it.onclick = () => batchMove(it.dataset.to);
    });
    const nb = menu.querySelector('[data-new]');
    if (nb) nb.onclick = () => {
      menu.classList.remove('show');
      const c = addCategory(false);
      if (c) batchMove(c.id);
    };
  }

  function batchMove(toCat) {
    const ids = [...selectedIds];
    if (ids.length === 0) { toast('请先选择条目'); return; }
    let moved = 0;
    entries.forEach(e => {
      if (!ids.includes(e.id)) return;
      // 移到未分类时删除 category 字段（视为未分类）
      if (toCat === 'uncategorized') delete e.category;
      else e.category = toCat;
      moved++;
    });
    saveDB();
    selectedIds.clear();
    $('batchMenu').classList.remove('show');
    renderCategoryMenu();
    renderVault();
    updateBatchBar();
    toast(`已将 ${moved} 项移至「${catName(toCat)}」`);
  }

  function batchDelete() {
    const ids = [...selectedIds];
    if (ids.length === 0) { toast('请先选择条目'); return; }
    if (!confirm(`确定删除选中的 ${ids.length} 个条目？此操作不可恢复。`)) return;
    entries = entries.filter(e => !ids.includes(e.id));
    saveDB();
    selectedIds.clear();
    renderCategoryMenu();
    renderVault();
    updateBatchBar();
    toast(`已删除 ${ids.length} 个条目`);
  }

  function setMultiMode(on) {
    multiMode = on;
    if (!on) selectedIds.clear();
    renderVault();
    updateBatchBar();
    if (on) toast('多选模式：点击卡片选择条目');
  }

  /* ---------------- 密码详情 ---------------- */
  function showPwdView(r) {
    const st = C.checkStrength(r.password || '');
    const rows = [
      ['平台 / 网站', r.platform],
      ['账号', r.account],
      ['密码', r.password],
      ['邮箱', r.email],
      ['手机号码', r.phone],
      ['备注', r.note],
      ['加密算法', r.algo === 'SM1' ? 'SM1（回退 SM4）' : r.algo],
    ];
    $('viewTitle').textContent = r.platform;
    renderViewRows(rows, { secretKeys: ['密码'], strength: st, strengthKey: '密码' });
    $('viewModal').classList.add('show');
  }

  /**
   * 渲染详情行
   * extra.secretKeys   需要默认隐藏并可切换显隐的字段名数组
   * extra.strength     强度对象 {percent,color,level}
   * extra.strengthKey  在哪一行下方显示强度条
   */
  function renderViewRows(rows, extra) {
    extra = extra || {};
    const secretKeys = extra.secretKeys || [];
    $('viewBody').innerHTML = rows.map(([k, v]) => {
      const has = (v || v === 0) ? true : false;
      const show = has ? v : '—';
      const isSecret = has && secretKeys.includes(k);
      const isStrength = extra.strength && extra.strengthKey === k && has;
      return `<div class="field">
        <label>${k}</label>
        <div class="pwd-row">
          <input type="${isSecret ? 'password' : 'text'}" value="${esc(String(show))}" readonly style="background:var(--blue-softer)"${isSecret ? ' data-secret="1"' : ''}>
          ${isSecret ? `<button class="ghost-btn eye-btn" data-eye="1" title="显示 / 隐藏">&#128065;</button>` : ''}
          ${has ? `<button class="ghost-btn" data-copy="${esc(String(v))}" title="复制">&#128203;</button>` : ''}
        </div>
        ${isStrength ? `<div class="strength-bar"><i style="width:${extra.strength.percent}%;background:${extra.strength.color}"></i></div><div style="font-size:12px;color:var(--text-sub);margin-top:5px">强度：<b style="color:${extra.strength.color}">${extra.strength.level}</b></div>` : ''}
      </div>`;
    }).join('');
    $('viewBody').querySelectorAll('[data-copy]').forEach(b => b.onclick = () => copy(b.getAttribute('data-copy')));
    bindEyeButtons($('viewBody'));
  }

  /* ---------------- 密码显隐切换（通用） ---------------- */
  // 给一组眼睛按钮绑定「明文 ⇄ 星号」切换
  function bindEyeButtons(scope) {
    (scope || document).querySelectorAll('[data-eye]').forEach(btn => {
      if (btn.dataset.eyeBound) return;
      btn.dataset.eyeBound = '1';
      btn.onclick = e => {
        e.stopPropagation();
        const input = btn.parentElement.querySelector('input');
        if (!input) return;
        const hidden = input.type === 'password';
        input.type = hidden ? 'text' : 'password';
        btn.classList.toggle('on', hidden);
        btn.title = hidden ? '隐藏密码' : '显示密码';
      };
    });
  }

  /* ---------------- 新增 / 编辑 密码条目 ---------------- */
  function setLogoPreview(dataUrl, letter) {
    currentLogo = dataUrl || '';
    const img = $('f_logoImg'), lt = $('f_logoLetter');
    if (dataUrl) { img.src = dataUrl; img.style.display = 'block'; lt.style.display = 'none'; }
    else { img.style.display = 'none'; lt.style.display = 'block'; lt.textContent = (letter || '?'); }
  }

  function openEntry(id) {
    editingId = id || null;
    $('entryModalTitle').textContent = id ? '编辑条目' : '新增条目';
    // 每次打开都回到「隐藏」状态，避免上次明文残留
    $('f_password').type = 'password';
    $('f_pwdEye').classList.remove('on');
    $('f_pwdEye').title = '显示 / 隐藏';
    // 每次打开都清空粘贴面板，绝不复用上次内容（修复粘贴缓存 BUG）
    resetPastePanel('f');
    refreshCategoryOptions();
    if (id) {
      const e = entries.find(x => x.id === id);
      decGeneric(e, F_PWD).then(r => {
        $('f_platform').value = r.platform || '';
        $('f_account').value = r.account || '';
        $('f_password').value = r.password || '';
        $('f_email').value = r.email || '';
        $('f_phone').value = r.phone || '';
        $('f_note').value = r.note || '';
        $('f_algo').value = r.algo || cfg.defaultAlgo;
        $('f_category').value = r.category || 'uncategorized';
        setLogoPreview(r.logo, (r.platform || '?').charAt(0).toUpperCase());
        updateFieldStrength();
      });
    } else {
      ['f_platform','f_account','f_password','f_email','f_phone','f_note','f_pasteText'].forEach(k => { if ($(k)) $(k).value = ''; });
      $('f_algo').value = cfg.defaultAlgo;
      $('f_category').value = currentCat || 'uncategorized';
      setLogoPreview('', '?');
      updateFieldStrength();
    }
    $('entryModal').classList.add('show');
    setTimeout(() => $('f_platform').focus(), 100);
  }

  async function saveEntry() {
    const platform = $('f_platform').value.trim();
    if (!platform) { toast('请填写平台 / 网站'); $('f_platform').focus(); return; }
    const raw = {
      id: editingId || ('e_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      platform,
      account: $('f_account').value.trim(),
      password: $('f_password').value,
      email: $('f_email').value.trim(),
      phone: $('f_phone').value.trim(),
      note: $('f_note').value.trim(),
    };
    const algo = $('f_algo').value;
    const category = $('f_category').value || 'uncategorized';
    const enc = await encGeneric(raw, F_PWD, algo, { logo: currentLogo || '', category });
    enc.strength = C.checkStrength(raw.password || '');
    if (editingId) entries[entries.findIndex(x => x.id === editingId)] = enc;
    else entries.push(enc);
    saveDB();
    $('entryModal').classList.remove('show');
    renderVault();
    toast(editingId ? '已保存修改' : '已新增条目');
  }

  function delEntry(id, name) {
    if (!confirm(`确定删除「${name}」？此操作不可恢复。`)) return;
    entries = entries.filter(x => x.id !== id);
    saveDB(); renderVault(); toast('已删除');
  }
  function updateFieldStrength() {
    const st = C.checkStrength($('f_password').value);
    $('f_bar').style.width = st.percent + '%';
    $('f_bar').style.background = st.color;
    $('f_level').textContent = st.level;
    $('f_level').style.color = st.color;
  }

  /* =========================================================================
   * 许可证管理
   * ========================================================================= */
  async function renderLicenses() {
    const list = $('licList');
    const kw = $('licSearch').value.trim().toLowerCase();
    list.innerHTML = '';
    const decoded = [];
    for (const e of licenses) decoded.push(await decGeneric(e, F_LIC));
    let shown = decoded.filter(r => {
      if (!kw) return true;
      return [r.platform, r.apikey, r.token, r.code, r.note].some(v => (v || '').toLowerCase().includes(kw));
    }).sort((a, b) => b.updated - a.updated);

    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${licenses.length === 0 ? '还没有许可证，点击右上角「新增许可证」添加' : '没有匹配的结果'}</p></div>`;
      return;
    }
    for (const r of shown) {
      const letter = (r.platform || '?').charAt(0).toUpperCase();
      const mask = s => s ? (s.length > 10 ? s.slice(0, 4) + '••••••' + s.slice(-3) : '••••••') : '—';
      const card = document.createElement('div');
      card.className = 'vault-card';
      card.innerHTML = `
        <div class="vault-ico">${letter}</div>
        <div class="vault-main">
          <div class="t">${esc(r.platform)}<span class="algo-tag">${algoLabel(r.algo)}</span>${r.expire ? `<span class="lic-tag">到期 ${esc(r.expire)}</span>` : ''}</div>
          <div class="m2">
            ${r.apikey ? `API密钥：${esc(mask(r.apikey))}　` : ''}
            ${r.token ? `令牌：${esc(mask(r.token))}　` : ''}
            ${r.code ? `激活码：${esc(mask(r.code))}` : ''}
            ${(!r.apikey && !r.token && !r.code) ? '<span style="color:#9aa5b1">无密钥信息</span>' : ''}
          </div>
        </div>
        <div class="vault-actions">
          <button class="icon-btn" data-act="view" title="查看详情">&#128065;</button>
          <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
        </div>`;
      card.querySelector('[data-act=view]').onclick = () => showLicView(r);
      card.querySelector('[data-act=edit]').onclick = () => openLic(r.id);
      card.querySelector('[data-act=del]').onclick = () => { if (confirm(`确定删除许可证「${r.platform}」？`)) { licenses = licenses.filter(x => x.id !== r.id); saveLic(); renderLicenses(); toast('已删除'); } };
      list.appendChild(card);
    }
  }
  function showLicView(r) {
    $('viewTitle').textContent = r.platform + ' · 许可证';
    renderViewRows([
      ['平台 / 网站名称', r.platform],
      ['API 密钥', r.apikey],
      ['令牌 Token', r.token],
      ['激活码', r.code],
      ['到期日期', r.expire],
      ['备注', r.note],
      ['加密算法', algoLabel(r.algo)],
    ], { secretKeys: ['API 密钥', '令牌 Token', '激活码'] });
    $('viewModal').classList.add('show');
  }
  function openLic(id) {
    editingLicId = id || null;
    $('licModalTitle').textContent = id ? '编辑许可证' : '新增许可证';
    // 重置密钥字段为隐藏
    document.querySelectorAll('[data-eye-for]').forEach(btn => {
      const input = $(btn.getAttribute('data-eye-for'));
      if (input) input.type = 'password';
      btn.classList.remove('on'); btn.title = '显示 / 隐藏';
    });
    if (id) {
      decGeneric(licenses.find(x => x.id === id), F_LIC).then(r => {
        $('l_platform').value = r.platform || '';
        $('l_apikey').value = r.apikey || '';
        $('l_token').value = r.token || '';
        $('l_code').value = r.code || '';
        $('l_expire').value = r.expire || '';
        $('l_note').value = r.note || '';
        $('l_algo').value = r.algo || cfg.defaultAlgo;
      });
    } else {
      ['l_platform','l_apikey','l_token','l_code','l_expire','l_note'].forEach(k => $(k).value = '');
      $('l_algo').value = cfg.defaultAlgo;
    }
    resetPastePanel('l');
    $('licModal').classList.add('show');
    setTimeout(() => $('l_platform').focus(), 100);
  }
  async function saveLic2() {
    const platform = $('l_platform').value.trim();
    if (!platform) { toast('请填写平台 / 网站名称'); $('l_platform').focus(); return; }
    const raw = {
      id: editingLicId || ('l_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      platform,
      apikey: $('l_apikey').value.trim(),
      token: $('l_token').value.trim(),
      code: $('l_code').value.trim(),
      expire: $('l_expire').value.trim(),
      note: $('l_note').value.trim(),
    };
    const enc = await encGeneric(raw, F_LIC, $('l_algo').value);
    if (editingLicId) licenses[licenses.findIndex(x => x.id === editingLicId)] = enc;
    else licenses.push(enc);
    saveLic();
    $('licModal').classList.remove('show');
    renderLicenses();
    toast(editingLicId ? '已保存修改' : '已新增许可证');
  }

  /* =========================================================================
   * 快递收件人
   * ========================================================================= */
  function expFullText(r) {
    const parts = [];
    if (r.name) parts.push('收件人：' + r.name);
    if (r.phone) parts.push('联系电话：' + r.phone);
    const addr = [r.region, r.address].filter(Boolean).join(' ');
    if (addr) parts.push('收货地址：' + addr);
    if (r.note) parts.push('备注：' + r.note);
    return parts.join('\n');
  }
  async function renderExpresses() {
    const list = $('expList');
    const kw = $('expSearch').value.trim().toLowerCase();
    list.innerHTML = '';
    const decoded = [];
    for (const e of expresses) decoded.push(await decGeneric(e, F_EXP));
    let shown = decoded.filter(r => {
      if (!kw) return true;
      return [r.name, r.phone, r.region, r.address, r.tag, r.note].some(v => (v || '').toLowerCase().includes(kw));
    }).sort((a, b) => b.updated - a.updated);

    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${expresses.length === 0 ? '还没有收件人，点击右上角「新增收件人」添加' : '没有匹配的结果'}</p></div>`;
      return;
    }
    for (const r of shown) {
      const addr = [r.region, r.address].filter(Boolean).join(' ');
      const card = document.createElement('div');
      card.className = 'vault-card';
      card.innerHTML = `
        <div class="vault-ico">&#128100;</div>
        <div class="vault-main">
          <div class="t">${esc(r.name)} <span style="color:var(--text-sub);font-weight:500;font-size:13px">${esc(r.phone)}</span>${r.tag ? `<span class="lic-tag">${esc(r.tag)}</span>` : ''}</div>
          <div class="m2">${esc(addr) || '<span style="color:#9aa5b1">无地址</span>'}</div>
        </div>
        <div class="vault-actions">
          <button class="copy-all-btn" data-act="copyall">&#128203; 复制整条</button>
          <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
        </div>`;
      card.querySelector('[data-act=copyall]').onclick = () => copy(expFullText(r));
      card.querySelector('[data-act=edit]').onclick = () => openExp(r.id);
      card.querySelector('[data-act=del]').onclick = () => { if (confirm(`确定删除收件人「${r.name}」？`)) { expresses = expresses.filter(x => x.id !== r.id); saveExp(); renderExpresses(); toast('已删除'); } };
      list.appendChild(card);
    }
  }
  function openExp(id) {
    editingExpId = id || null;
    $('expModalTitle').textContent = id ? '编辑收件人' : '新增收件人';
    if (id) {
      decGeneric(expresses.find(x => x.id === id), F_EXP).then(r => {
        $('x_name').value = r.name || '';
        $('x_phone').value = r.phone || '';
        $('x_region').value = r.region || '';
        $('x_address').value = r.address || '';
        $('x_tag').value = r.tag || '';
        $('x_note').value = r.note || '';
        $('x_algo').value = r.algo || cfg.defaultAlgo;
      });
    } else {
      ['x_name','x_phone','x_region','x_address','x_tag','x_note'].forEach(k => $(k).value = '');
      $('x_algo').value = cfg.defaultAlgo;
    }
    resetPastePanel('x');
    $('expModal').classList.add('show');
    setTimeout(() => $('x_name').focus(), 100);
  }
  async function saveExp2() {
    const name = $('x_name').value.trim();
    const phone = $('x_phone').value.trim();
    const address = $('x_address').value.trim();
    if (!name) { toast('请填写收件人'); $('x_name').focus(); return; }
    if (!phone) { toast('请填写联系方式'); $('x_phone').focus(); return; }
    if (!address) { toast('请填写详细地址'); $('x_address').focus(); return; }
    const raw = {
      id: editingExpId || ('x_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      name, phone, address,
      region: $('x_region').value.trim(),
      tag: $('x_tag').value.trim(),
      note: $('x_note').value.trim(),
    };
    const enc = await encGeneric(raw, F_EXP, $('x_algo').value);
    if (editingExpId) expresses[expresses.findIndex(x => x.id === editingExpId)] = enc;
    else expresses.push(enc);
    saveExp();
    $('expModal').classList.remove('show');
    renderExpresses();
    toast(editingExpId ? '已保存修改' : '已新增收件人');
  }

  /* =========================================================================
   * 密码生成器
   * ========================================================================= */
  function genOpts() {
    return {
      length: parseInt($('lenRange').value, 10),
      upper: $('optUpper').checked, lower: $('optLower').checked,
      digits: $('optDigits').checked, symbols: $('optSymbols').checked,
    };
  }
  function doGenerate() {
    const pwd = C.generatePassword(genType, genOpts());
    $('genPwd').textContent = pwd;
    const st = C.checkStrength(pwd);
    $('genBar').style.width = st.percent + '%';
    $('genBar').style.background = st.color;
    $('genLevel').textContent = st.level;
    $('genLevel').style.color = st.color;
    $('genLen').textContent = `长度 ${pwd.length}`;
  }
  function setGenType(type) {
    genType = type;
    document.querySelectorAll('[data-type]').forEach(t => t.classList.toggle('active', t.dataset.type === type));
    const isPin = type === 'pin';
    ['upper','lower','symbols'].forEach(k => {
      const row = document.querySelector(`[data-opt=${k}]`);
      row.style.opacity = isPin ? .4 : 1;
      row.style.pointerEvents = isPin ? 'none' : 'auto';
    });
    if (isPin) { $('lenRange').min = 4; $('lenRange').max = 12; if ($('lenRange').value > 12) $('lenRange').value = 6; }
    else { $('lenRange').min = 4; $('lenRange').max = 40; }
    $('lenVal').textContent = $('lenRange').value;
    doGenerate();
  }

  /* =========================================================================
   * 用户名生成器
   * ========================================================================= */
  const UN_HINT = {
    nickname: '昵称型如 happyTiger88',
    professional: '正式型如 clever.eagle',
    gamer: '游戏型如 xXNinjaRaven42Xx',
    random: '随机型如 k7Rq2mXp9A',
  };
  function doGenUsername() {
    const len = parseInt($('unLenRange').value, 10);
    const un = C.genUsername(unStyle, { length: len });
    $('unOut').textContent = un;
    $('unLen').textContent = `长度 ${un.length}`;
  }
  function setUnStyle(style) {
    unStyle = style;
    document.querySelectorAll('[data-un]').forEach(t => t.classList.toggle('active', t.dataset.un === style));
    $('unHint').textContent = UN_HINT[style] || '';
    const row = document.querySelector('[data-un-opt=length]');
    row.style.opacity = style === 'random' ? 1 : .4;
    row.style.pointerEvents = style === 'random' ? 'auto' : 'none';
    doGenUsername();
  }

  /* =========================================================================
   * 加密 Excel 离线备份
   * ========================================================================= */
  // 记住本次登录的主密码（仅在内存中，用于「复用主密码」选项）
  let sessionPassword = '';
  let lastExportPath = '';

  function pad2(n) { return String(n).padStart(2, '0'); }
  function backupFileName() {
    const d = new Date();
    return `密码备份_${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}.xlsx`;
  }
  function catLabelOf(e) {
    if (!e.category || e.category === 'uncategorized') return '未分类';
    if (e.category === 'company') return '公司';
    if (e.category === 'personal') return '个人';
    const c = categories.find(x => x.id === e.category);
    return c ? c.name : '未分类';
  }
  function fmtTime(ts) {
    if (!ts) return '';
    const d = new Date(ts);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  async function buildExportRows() {
    const list = [];
    for (const e of entries) list.push(await decGeneric(e, F_PWD));
    return list;
  }

  async function exportEncryptedXlsx() {
    if (!window.spAPI || !window.spAPI.exportXlsx) {
      toast('当前环境不支持导出，请在桌面客户端中使用'); return;
    }
    if (entries.length === 0) { toast('还没有密码条目可导出'); return; }

    // 1) 确定打开密码
    const useMaster = $('xlUseMaster').checked;
    let pwd = '';
    if (useMaster) {
      if (!sessionPassword) {
        pwd = prompt('为确认身份，请输入当前解锁主密码：') || '';
        if (!pwd) { toast('已取消导出'); return; }
        // 校验主密码是否正确，避免导出后用错密码
        try {
          const auth = JSON.parse(localStorage.getItem(AUTH_KEY));
          const { keyBytes } = await C.deriveKey(pwd, auth.salt);
          const chk = await C.decrypt(auth.verifier, keyBytes);
          if (chk !== 'SECUREPASS_OK') throw new Error();
        } catch { toast('主密码错误，已取消导出'); return; }
      } else {
        pwd = sessionPassword;
      }
    } else {
      pwd = $('xlPwd').value;
      if (!pwd) { $('xlPwd').focus(); toast('请先设置备份打开密码'); return; }
      if (pwd.length < 6) { toast('备份密码建议至少 6 位'); return; }
      const pwd2 = prompt('请再次输入备份打开密码确认：');
      if (pwd2 === null) return;
      if (pwd2 !== pwd) { toast('两次输入的备份密码不一致'); return; }
    }

    const btn = $('xlExportBtn');
    const oldTxt = btn.textContent;
    btn.disabled = true; btn.textContent = '正在加密导出…';

    try {
      const decoded = await buildExportRows();
      // 表头顺序固定，便于后续 Excel 统计
      const headers = [
        { header: '平台 / 网站', key: 'platform', width: 22 },
        { header: '分类', key: 'categoryLabel', width: 14 },
        { header: '账号', key: 'account', width: 24 },
        { header: '密码', key: 'password', width: 24 },
        { header: '邮箱', key: 'email', width: 26 },
        { header: '手机号码', key: 'phone', width: 16 },
        { header: '加密算法', key: 'algoLabel', width: 12 },
        { header: '备注', key: 'note', width: 30 },
        { header: '更新时间', key: 'updatedAt', width: 18 }
      ];
      const rows = decoded.map(r => ({
        platform: r.platform || '',
        categoryLabel: catLabelOf({ category: r.category }),
        account: r.account || '',
        password: r.password || '',
        email: r.email || '',
        phone: r.phone || '',
        algoLabel: r.algo === 'SM1' ? 'SM1→SM4' : (r.algo || ''),
        note: r.note || '',
        updatedAt: fmtTime(r.updated)
      }));

      const res = await window.spAPI.exportXlsx({
        rows, headers,
        sheetName: '账号备份',
        password: pwd,
        defaultName: backupFileName()
      });

      if (!res || !res.ok) {
        if (res && res.stage === 'cancel') { toast('已取消导出'); return; }
        // 容错提示：文件占用 / 权限 / 磁盘空间等
        alert('导出失败\n\n' + ((res && res.message) || '未知错误') +
          (res && res.code ? `\n\n错误码：${res.code}` : '') +
          '\n\n建议：关闭已打开的 Excel 文件后重试，或换一个保存位置。');
        $('xlHint').textContent = '导出失败：' + ((res && res.message) || '未知错误');
        return;
      }

      lastExportPath = res.path || '';
      $('xlOpenFolderBtn').style.display = '';
      $('xlHint').textContent = `已导出 ${res.count} 条 · ${(res.bytes / 1024).toFixed(1)} KB · ${res.name}`;
      toast(`已导出加密 Excel：${res.name}`);
    } catch (err) {
      alert('导出过程出错：' + (err && err.message ? err.message : err) + '\n\n请重试，或改用「导出 JSON 备份」。');
    } finally {
      btn.disabled = false; btn.textContent = oldTxt;
    }
  }


  /* =========================================================================
   * 浏览器密码 CSV 导入（Chrome / Edge / Brave / Opera / Safari / 1Password）
   * ========================================================================= */
  // RFC 4180 CSV 解析：支持引号包裹、内嵌逗号/换行/双写转义引号
  function parseCSV(text) {
    const rows = [];
    let row = [], field = '', inQuotes = false;
    // 去掉 UTF-8 BOM
    const s = String(text || '').replace(/^\uFEFF/, '');
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (inQuotes) {
        if (ch === '"') {
          if (s[i + 1] === '"') { field += '"'; i++; }  // "" → "
          else inQuotes = false;
        } else field += ch;
      } else {
        if (ch === '"') inQuotes = true;
        else if (ch === ',') { row.push(field); field = ''; }
        else if (ch === '\r') { /* 忽略，由 \n 处理 */ }
        else if (ch === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
        else field += ch;
      }
    }
    // 收尾最后一个字段/行
    if (field.length || row.length) { row.push(field); rows.push(row); }
    return rows.filter(r => r.some(c => String(c).trim() !== ''));
  }

  // 表头别名 → 内部字段
  const CSV_HEADER_ALIAS = {
    platform: ['name', 'title', 'url', 'website', 'site', 'platform', 'login_uri', 'origin',
               '网站', '名称', '平台', '网址', '应用', '登录地址'],
    account:  ['username', 'login', 'user', 'account', 'login_username', '用户名', '账号', '登录名'],
    password: ['password', 'pass', 'pwd', 'login_password', '密码', '口令'],
    note:     ['note', 'notes', 'remark', 'comments', '备注', '说明', '描述']
  };

  function matchCsvHeader(h) {
    const s = String(h || '').trim().toLowerCase().replace(/^\uFEFF/, '');
    for (const field of Object.keys(CSV_HEADER_ALIAS)) {
      if (CSV_HEADER_ALIAS[field].some(a => a === s)) return field;
    }
    return null;
  }

  // 知名品牌的标准写法（避免 github → Github 这类大小写不一致）
  const BRAND_NAME = {
    github: 'GitHub', google: 'Google', gmail: 'Gmail', microsoft: 'Microsoft', apple: 'Apple',
    amazon: 'Amazon', facebook: 'Facebook', twitter: 'Twitter', instagram: 'Instagram',
    linkedin: 'LinkedIn', dropbox: 'Dropbox', adobe: 'Adobe', openai: 'OpenAI', netflix: 'Netflix',
    spotify: 'Spotify', paypal: 'PayPal', youtube: 'YouTube', reddit: 'Reddit', zoom: 'Zoom',
    slack: 'Slack', notion: 'Notion', figma: 'Figma', discord: 'Discord', telegram: 'Telegram',
    taobao: '淘宝', alipay: '支付宝', jd: '京东', weibo: '微博', bilibili: '哔哩哔哩',
    qq: 'QQ', baidu: '百度', tencent: '腾讯', aliyun: '阿里云', alibaba: '阿里巴巴',
    weixin: '微信', wechat: '微信', zhihu: '知乎', douyin: '抖音', xiaomi: '小米',
    messenger: 'Telegram', whatsapp: 'WhatsApp', line: 'LINE', skype: 'Skype',
    '163': '网易', netease: '网易', ctrip: '携程', meituan: '美团', pinduoduo: '拼多多',
    sogou: '搜狗', ximalaya: '喜马拉雅', youku: '优酷', iqiyi: '爱奇艺'
  };
  // 常见子域前缀，识别平台时应剥离
  const SUBDOMAIN_PREFIX = /^(accounts|login|auth|signin|sign-in|www|mail|my|secure|sso|id|passport|member|user)\./i;

  // 反域名式应用包名判定：真实域名不会以 com./org./net./io./cn. 开头，
  // 这类串（如 com.tencent.mm）无法作为网址访问，取图标时应直接跳过
  const REVERSE_DOMAIN_PKG = /^(com|org|net|io|cn|me|edu|gov|de|fr|uk|jp|tw|hk)\.[a-z0-9_]+(\.[a-z0-9_]+)+$/i;
  function isReverseDomainPackage(s) {
    return REVERSE_DOMAIN_PKG.test(String(s || '').trim());
  }

  // 已知 Android/iOS 应用包名 → 品牌名（优先精确匹配，避免末段歧义）
  const PKG_BRAND = {
    'com.tencent.mm': '微信',
    'com.tencent.mobileqq': 'QQ',
    'com.tencent.wework': '企业微信',
    'org.telegram.messenger': 'Telegram',
    'com.whatsapp': 'WhatsApp',
    'com.alibaba.android.rimet': '钉钉',
    'com.ss.android.lark': '飞书',
    'com.taobao.taobao': '淘宝',
    'com.eg.android.alipaygphone': '支付宝',
    'com.sina.weibo': '微博',
    'tv.danmaku.bili': '哔哩哔哩',
    'com.ss.android.ugc.aweme': '抖音',
    'com.xingin.xhs': '小红书',
    'com.jingdong.app.mall': '京东',
    'com.netease.mail': '网易',
    'com.google.android.gm': 'Gmail',
    'com.github.android': 'GitHub',
    'com.microsoft.office.outlook': 'Microsoft'
  };

  // 从 URL / 域名 / Android 包名 推导可读平台名
  function platformFromUrl(u) {
    const s = String(u || '').trim();
    if (!s) return '';

    // 0) 先识别 Android/iOS 应用包名：com.tencent.mm / org.telegram.messenger
    //    特征是以 com./org./net./io./cn. 等开头且至少 3 段（真实域名不会以 com. 打头）
    if (isReverseDomainPackage(s)) {
      const pkg = s.toLowerCase();
      // 精确包名表优先（com.tencent.mm 应识别为「微信」而非「腾讯」）
      if (PKG_BRAND[pkg]) return PKG_BRAND[pkg];
      const seg = pkg.split('.').filter(Boolean);
      // 从后往前找第一个能命中品牌表的分段（tencent、telegram 都能命中）
      for (let i = seg.length - 1; i >= 1; i--) {
        if (BRAND_NAME[seg[i]]) return BRAND_NAME[seg[i]];
      }
      // 都不命中：取末段；末段过短（如 mm、app）则取倒数第二段
      const last = seg[seg.length - 1];
      const pick = last.length <= 2 && seg.length >= 3 ? seg[seg.length - 2] : last;
      return pick.charAt(0).toUpperCase() + pick.slice(1);
    }

    // 1) 提取主机名（去掉协议、路径、查询、端口）
    let host = '';
    const m = s.match(/^(?:https?:\/\/)?([^\/\s?#]+)/i);
    if (m) host = m[1].replace(/:\d+$/, '').replace(/^www\./i, '').toLowerCase();

    // 判断是否为合法域名
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host) && /\.[a-z]{2,}$/i.test(host)) {
      const parts = host.split('.');
      // 2) 从右往左找「注册域名主体」：跳过公共后缀
      const PUBLIC_SUFFIX2 = ['com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn', 'co.uk', 'co.jp', 'com.hk', 'com.tw'];
      const tail2 = parts.slice(-2).join('.');
      let core;
      if (PUBLIC_SUFFIX2.includes(tail2) && parts.length >= 3) {
        core = parts[parts.length - 3];
      } else {
        core = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
      }
      // 3) 优先用品牌标准名
      if (BRAND_NAME[core]) return BRAND_NAME[core];
      // 4) 无品牌映射：返回剥离子域前缀后的主机名
      const cleaned = host.replace(SUBDOMAIN_PREFIX, '');
      const segCore = cleaned.split('.')[0];
      if (BRAND_NAME[segCore]) return BRAND_NAME[segCore];
      return cleaned;
    }

    return s;
  }

  async function importBrowserCsv(file) {
    let text = '';
    try { text = await file.text(); }
    catch { toast('读取文件失败'); return; }

    const rows = parseCSV(text);
    if (rows.length < 2) { alert('CSV 文件为空或格式不正确。\n\n请确认导出的是浏览器密码 CSV，且至少包含表头与一行数据。'); return; }

    // 识别表头（第一行）
    const header = rows[0].map(matchCsvHeader);
    if (!header.includes('password')) {
      alert('未识别到密码列。\n\n请确认这份 CSV 是浏览器导出的密码文件（表头应包含 name/url、username、password 等）。');
      return;
    }

    const col = {};
    header.forEach((f, i) => { if (f && col[f] === undefined) col[f] = i; });
    const get = (r, f) => (col[f] !== undefined ? String(r[col[f]] ?? '').trim() : '');

    // 现有条目的去重索引：platform + account 小写
    const existKey = new Set();
    for (const e of entries) {
      const d = await decGeneric(e, F_PWD);
      existKey.add((platKey(d.platform) + '\u0000' + (d.account || '').toLowerCase()));
    }

    const category = $('csvCategory').value || 'uncategorized';
    const algo = cfg.defaultAlgo;
    let added = 0, skippedDup = 0, skippedEmpty = 0;
    let logoOk = 0, logoSkip = 0;

    // 同一域名在一次导入中只请求一次图标，显著加快批量导入
    const logoCache = new Map();   // host -> dataURL | ''
    const canFetchIcon = !!(window.spAPI && window.spAPI.fetchFavicon);

    const btn = $('csvImportBtn');
    const oldBtnText = btn.textContent;
    const updateProgress = (cur, total) => {
      btn.textContent = `⏳ 正在导入 ${cur}/${total}…`;
    };

    // 先筛出有效记录，便于显示进度
    const validRows = [];
    for (let i = 1; i < rows.length; i++) {
      const r = rows[i];
      const pwd = get(r, 'password');
      const rawPlatform = get(r, 'platform');
      const platform = platformFromUrl(rawPlatform);
      if (!pwd || !platform) { skippedEmpty++; continue; }
      validRows.push({ r, pwd, account: get(r, 'account'), rawPlatform, platform });
    }

    btn.disabled = true;
    if (canFetchIcon) updateProgress(0, validRows.length);

    for (let idx = 0; idx < validRows.length; idx++) {
      const { r, pwd, account, rawPlatform, platform } = validRows[idx];
      const key = platKey(platform) + '\u0000' + account.toLowerCase();
      if (existKey.has(key)) { skippedDup++; continue; }
      existKey.add(key);

      // 按 url 字段检索图标：命中则保存，未命中则跳过（保持字母占位）
      let logo = '';
      if (canFetchIcon) {
        const host = resolveIconHost(rawPlatform, platform);
        if (host) {
          if (logoCache.has(host)) {
            logo = logoCache.get(host);
          } else {
            try {
              logo = (await window.spAPI.fetchFavicon(host)) || '';
            } catch { logo = ''; }
            logoCache.set(host, logo);
          }
          if (logo) logoOk++; else logoSkip++;
        } else {
          logoSkip++;   // 无法推导域名的记录，视为无图标可拉取
        }
        updateProgress(idx + 1, validRows.length);
      }

      const raw = {
        id: 'e_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
        platform,
        account,
        password: pwd,
        email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(account) ? account : '',
        phone: '',
        note: get(r, 'note') || (rawPlatform && rawPlatform !== platform ? '来源：' + rawPlatform : '')
      };
      const enc = await encGeneric(raw, F_PWD, algo, { logo, category });
      enc.strength = C.checkStrength(pwd);
      entries.push(enc);
      added++;
    }

    btn.disabled = false;
    btn.textContent = oldBtnText;

    if (added > 0) { saveDB(); renderCategoryMenu(); renderVault(); }

    const parts = [`成功导入 ${added} 条`];
    if (skippedDup) parts.push(`跳过重复 ${skippedDup} 条`);
    if (skippedEmpty) parts.push(`跳过无效 ${skippedEmpty} 条`);
    if (canFetchIcon) parts.push(`图标命中 ${logoOk} 个 / 未找到 ${logoSkip} 个`);
    $('csvHint').textContent = parts.join(' · ');
    alert('浏览器密码导入完成\n\n' + parts.join('\n') +
      (added ? `\n\n已归入「${catName(category)}」，可在密码库中查看。` : ''));
    if (added) toast(`已导入 ${added} 条密码`);
  }

  /* =========================================================================
   * 导入 / 导出 / 清空 / 改密
   * ========================================================================= */
  function exportBackup() {
    const data = {
      auth: JSON.parse(localStorage.getItem(AUTH_KEY)),
      db: entries, lic: licenses, exp: expresses, cfg, categories,
      exportedAt: new Date().toISOString(), app: '守钥 Shouyao', version: APP_VERSION
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `守钥备份_${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    toast('已导出加密备份（内容仍为密文）');
  }
  function importBackup(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(reader.result);
        if (!data.auth || !data.db) throw new Error();
        if (!confirm('导入将覆盖当前所有数据，且需使用备份时的解锁密码。确定继续？')) return;
        localStorage.setItem(AUTH_KEY, JSON.stringify(data.auth));
        localStorage.setItem(DB_KEY, JSON.stringify(data.db));
        localStorage.setItem(LIC_KEY, JSON.stringify(data.lic || []));
        localStorage.setItem(EXP_KEY, JSON.stringify(data.exp || []));
        if (data.cfg) localStorage.setItem(CFG_KEY, JSON.stringify(data.cfg));
        localStorage.setItem(CAT_KEY, JSON.stringify(data.categories || []));
        toast('导入成功，请用备份时的密码重新解锁');
        setTimeout(lockNow, 800);
      } catch { toast('备份文件无效'); }
    };
    reader.readAsText(file);
  }
  function clearAll() {
    if (!confirm('⚠️ 将永久删除所有数据与解锁密码设置，无法恢复！确定清空？')) return;
    if (!confirm('请再次确认：所有数据将被彻底清除。')) return;
    [DB_KEY, LIC_KEY, EXP_KEY, AUTH_KEY, CFG_KEY, CAT_KEY, GUARD_KEY].forEach(k => localStorage.removeItem(k));
    toast('已清空全部数据');
    setTimeout(() => location.reload(), 700);
  }
  async function changeLockPassword() {
    const oldP = prompt('请输入当前解锁密码：');
    if (oldP === null) return;
    const auth = JSON.parse(localStorage.getItem(AUTH_KEY));
    const { keyBytes: oldKey } = await C.deriveKey(oldP, auth.salt);
    try {
      const chk = await C.decrypt(auth.verifier, oldKey);
      if (chk !== 'SECUREPASS_OK') throw new Error();
    } catch { toast('当前密码错误'); return; }
    const newP = prompt('请输入新的解锁密码（至少 4 位）：');
    if (newP === null) return;
    if (newP.length < 4) { toast('新密码太短'); return; }
    if (newP !== prompt('请再次输入新密码确认：')) { toast('两次输入不一致'); return; }

    // 重新加密三类数据
    const decP = []; for (const e of entries)   decP.push({ src: await decGeneric(e, F_PWD, oldKey), logo: e.logo || '' });
    const decL = []; for (const e of licenses)  decL.push(await decGeneric(e, F_LIC, oldKey));
    const decX = []; for (const e of expresses) decX.push(await decGeneric(e, F_EXP, oldKey));
    const { keyBytes: newKey, saltB64 } = await C.deriveKey(newP);
    masterKey = newKey;
    sessionPassword = newP;
    entries = []; for (const d of decP) { const en = await encGeneric(d.src, F_PWD, d.src.algo, { logo: d.logo, category: d.src.category || 'uncategorized' }); en.strength = C.checkStrength(d.src.password || ''); entries.push(en); }
    licenses = []; for (const d of decL) licenses.push(await encGeneric(d, F_LIC, d.algo));
    expresses = []; for (const d of decX) expresses.push(await encGeneric(d, F_EXP, d.algo));
    const verifier = await C.encrypt('AES-256', 'SECUREPASS_OK', masterKey);
    localStorage.setItem(AUTH_KEY, JSON.stringify({ salt: saltB64, verifier }));
    saveAll();
    toast('解锁密码已更新');
  }

  /* =========================================================================
   * 智能粘贴识别
   * ========================================================================= */
  // 字段别名映射：把各种导出格式的键名归一化（密码条目）
  const PASTE_ALIAS = {
    platform: ['平台', '网站', '站点', '应用', '名称', 'platform', 'site', 'app', 'name', 'service', '网址', 'url'],
    account:  ['账号', '用户', '用户名', '登录名', '登录账号', 'account', 'username', 'user', 'login', 'uid'],
    password: ['密码', '口令', 'password', 'pwd', 'pass', 'secret'],
    email:    ['邮箱', '电子邮件', '电子邮箱', 'email', 'e-mail', 'mail'],
    phone:    ['手机', '手机号', '手机号码', '电话', 'phone', 'mobile', 'tel'],
    note:     ['备注', '说明', '描述', 'note', 'remark', 'desc', 'comment']
  };
  // 许可证字段别名
  const PASTE_ALIAS_LIC = {
    platform: ['平台', '网站', '站点', '应用', '名称', '服务', 'platform', 'site', 'app', 'name', 'service', '网址', 'url'],
    apikey:   ['api密钥', 'api key', 'apikey', 'api_key', 'key', '密钥', 'secret key', '公钥'],
    token:    ['令牌', 'token', 'access token', 'accesstoken', 'access_token', 'secret', 'bearer', '凭证'],
    code:     ['激活码', '许可证', '序列号', '注册码', 'license', 'licence', 'serial', 'code', 'cdkey', 'key code'],
    expire:   ['到期', '有效期', '到期日期', '过期时间', 'expire', 'expiry', 'expires', 'expiration', 'valid until', '截止日期'],
    note:     ['备注', '说明', '描述', '用途', 'note', 'remark', 'desc', 'comment']
  };
  // 快递收件人字段别名
  const PASTE_ALIAS_EXP = {
    name:    ['收件人', '姓名', '名字', '联系人', 'name', 'receiver', 'fullname', 'contact'],
    phone:   ['手机', '手机号', '手机号码', '电话', '联系电话', '联系方式', 'phone', 'mobile', 'tel', 'telephone'],
    region:  ['地区', '所在地区', '省市区', '城市', 'region', 'area', 'city', 'province'],
    address: ['地址', '详细地址', '收货地址', '街道', 'address', 'addr', 'street'],
    tag:     ['标签', '分类', '标记', 'tag', 'label', 'type'],
    note:    ['备注', '说明', '描述', '邮编', 'note', 'remark', 'desc', 'comment', 'zip', 'zipcode']
  };
  // 通用键名归一化
  function normalizeKeyIn(k, alias) {
    const s = String(k || '').trim().toLowerCase()
      .replace(/^[\s\-*•·:：]+|[\s:：]+$/g, '')
      .replace(/[\s_\-]+/g, ' ');
    for (const field of Object.keys(alias)) {
      if (alias[field].some(a => a.toLowerCase().replace(/[\s_\-]+/g, ' ') === s)) return field;
    }
    return null;
  }
  function normalizeKey(k) { return normalizeKeyIn(k, PASTE_ALIAS); }

  /**
   * 通用智能拆分解析
   * @param {string} text   粘贴的原始文本
   * @param {object} alias  字段别名表
   * @param {object} opts   { blankFields:[], autoEmail:bool }
   * @returns {object} 解析出的字段对象
   */
  function parseWithAlias(text, alias, opts) {
    opts = opts || {};
    const result = {};
    (opts.blankFields || Object.keys(alias)).forEach(f => { result[f] = ''; });
    const lines = String(text || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const leftovers = [];

    // 第一遍：key: value / key=value / key 为 value
    for (const line of lines) {
      const m = line.match(/^\s*([^:：=]{1,24})\s*[:：=]\s*(.+)$/);
      if (m) {
        const field = normalizeKeyIn(m[1], alias);
        if (field) {
          const value = m[2].trim();
          if (!result[field]) { result[field] = value; continue; }
        }
      }
      leftovers.push(line);
    }

    // 第二遍：从残留行中自动识别（邮箱 / 手机号 / URL / 纯数字日期）
    for (const line of leftovers) {
      let used = false;
      if (!result.email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(line)) { result.email = line; used = true; }
      else if (!result.phone && /^(\+?\d[\d\s\-()]{6,}\d)$/.test(line)) { result.phone = line.replace(/\s/g, ''); used = true; }
      if (!used) {
        const urlm = line.match(/https?:\/\/([^\/\s?]+)/i);
        if (urlm && !result.platform) { result.platform = urlm[1].replace(/^www\./i, ''); used = true; }
      }
      // 形如 2027-01-01 / 2027/01/01 / 2027年1月1日 的日期
      if (!used && result.expire === '' && /\b(20\d{2})[-\/年.](\d{1,2})[-\/月.](\d{1,2})/.test(line)) {
        const dm = line.match(/\b(20\d{2})[-\/年.](\d{1,2})[-\/月.](\d{1,2})/);
        result.expire = `${dm[1]}-${String(dm[2]).padStart(2, '0')}-${String(dm[3]).padStart(2, '0')}`;
        used = true;
      }
      if (!used && line.length > 1) {
        if ('address' in result && !result.address && /\d/.test(line) && line.length >= 6) {
          result.address = line;
        } else if ('account' in result) {
          // 密码库：单行且无字段名的内容，猜为账号
          if (!result.account && !/[\s]{2,}/.test(line) && line.length <= 40) result.account = line;
          else result.note = result.note ? result.note + '；' + line : line;
        } else {
          result.note = result.note ? result.note + '；' + line : line;
        }
      }
    }

    // 第三遍：账号为邮箱时同步邮箱字段
    if (opts.autoEmail && !result.email && result.account && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(result.account)) {
      result.email = result.account;
    }
    return result;
  }

  function parseSmartPaste(text) {
    return parseWithAlias(text, PASTE_ALIAS, { autoEmail: true, blankFields: ['platform','account','password','email','phone','note'] });
  }

  /**
   * 把解析结果写入表单（已有值不覆盖，避免误删手填内容）
   */
  function fillPasteResult(r, prefix, fields, hintEl, after) {
    let filled = 0;
    fields.forEach(k => {
      const el = $(prefix + k);
      if (el && r[k] && !el.value.trim()) { el.value = r[k]; filled++; }
    });
    if (after) after(r, filled);
    if (hintEl) hintEl.textContent = filled ? `已识别并填充 ${filled} 个字段` : '未识别到新字段，请检查格式';
    toast(filled ? `已识别填充 ${filled} 个字段` : '未识别到字段');
    return filled;
  }

  /**
   * 彻底重置一个智能粘贴面板（清空内容、收起、恢复提示文案）
   * @param {string} prefix  'f' | 'l' | 'x'
   */
  const PASTE_PANEL_DEFAULT_HINT = {
    f: '支持「字段：值」、key=value、邮箱/手机号自动识别',
    l: '支持「字段：值」、key=value、日期自动识别',
    x: '支持「字段：值」、key=value、地址自动识别'
  };
  function resetPastePanel(prefix) {
    const ta = $(prefix + '_pasteText');
    const body = $(prefix + '_pasteBody');
    const toggle = $(prefix + '_pasteToggle');
    const hint = $(prefix + '_pasteHint');
    if (ta) ta.value = '';
    if (body) body.style.display = 'none';
    if (toggle) toggle.textContent = '展开 ▾';
    if (hint) hint.textContent = PASTE_PANEL_DEFAULT_HINT[prefix] || '';
  }

  /**
   * 识别成功后的收尾：清空粘贴框并收起面板，绝不保留上次内容
   * （修复「识别后内容残留、下次打开弹窗仍是旧文本」的缓存 BUG）
   */
  function clearPasteAfterParse(prefix) {
    const ta = $(prefix + '_pasteText');
    const body = $(prefix + '_pasteBody');
    const toggle = $(prefix + '_pasteToggle');
    if (ta) ta.value = '';
    if (body) body.style.display = 'none';
    if (toggle) toggle.textContent = '展开 ▾';
  }

  function applySmartPaste() {
    const text = $('f_pasteText').value.trim();
    if (!text) { toast('请先粘贴内容'); return; }
    const r = parseSmartPaste(text);
    const filled = fillPasteResult(r, 'f_', ['platform','account','password','email','phone','note'], $('f_pasteHint'), rr => {
      updateFieldStrength();
      if (rr.platform) {
        setLogoPreview('', rr.platform.trim().charAt(0).toUpperCase());
        autoFetchIcon(rr.platform); // 有平台名时自动尝试拉取图标
      }
    });
    // 识别后无论是否填充成功，都清空粘贴内容（已识别的无需保留）
    if (filled > 0) clearPasteAfterParse('f');
  }

  /* ---------------- 许可证智能粘贴 ---------------- */
  function applyPasteLic() {
    const text = $('l_pasteText').value.trim();
    if (!text) { toast('请先粘贴内容'); return; }
    const r = parseWithAlias(text, PASTE_ALIAS_LIC, {
      blankFields: ['platform','apikey','token','code','expire','note']
    });
    const filled = fillPasteResult(r, 'l_', ['platform','apikey','token','code','expire','note'], $('l_pasteHint'));
    if (filled > 0) clearPasteAfterParse('l');
  }

  /* ---------------- 收件人智能粘贴 ---------------- */
  function applyPasteExp() {
    const text = $('x_pasteText').value.trim();
    if (!text) { toast('请先粘贴内容'); return; }
    const r = parseWithAlias(text, PASTE_ALIAS_EXP, {
      blankFields: ['name','phone','region','address','tag','note']
    });
    const filled = fillPasteResult(r, 'x_', ['name','phone','region','address','tag','note'], $('x_pasteHint'));
    if (filled > 0) clearPasteAfterParse('x');
  }

  /* ---------------- 智能粘贴面板展开/收起 ---------------- */
  function bindPastePanel(toggleId, bodyId) {
    const t = $(toggleId), b = $(bodyId);
    if (!t || !b) return;
    t.onclick = () => {
      const open = b.style.display === 'none';
      b.style.display = open ? 'flex' : 'none';
      t.textContent = open ? '收起 ▴' : '展开 ▾';
      if (open) { const ta = b.querySelector('textarea'); if (ta) setTimeout(() => ta.focus(), 60); }
    };
  }

  /* =========================================================================
   * 自动拉取平台图标
   * ========================================================================= */
  // 常见平台名 → 域名映射（无映射时用名称拼 .com 兜底）
  const PLATFORM_DOMAIN = {
    'github': 'github.com', 'google': 'google.com', 'gmail': 'gmail.com', 'baidu': 'baidu.com',
    'taobao': 'taobao.com', '淘宝': 'taobao.com', 'jd': 'jd.com', '京东': 'jd.com',
    '微信': 'weixin.qq.com', 'wechat': 'weixin.qq.com', 'weixin': 'weixin.qq.com',
    'qq': 'qq.com', '微博': 'weibo.com', 'weibo': 'weibo.com',
    'bilibili': 'bilibili.com', 'b站': 'bilibili.com', '哔哩哔哩': 'bilibili.com',
    '网易': '163.com', '163': '163.com', 'netease': '163.com',
    '腾讯': 'tencent.com', 'tencent': 'tencent.com', '阿里云': 'aliyun.com', 'aliyun': 'aliyun.com',
    '阿里': 'alibaba.com', '阿里巴巴': 'alibaba.com', 'alibaba': 'alibaba.com',
    '支付宝': 'alipay.com', 'alipay': 'alipay.com',
    'apple': 'apple.com', '苹果': 'apple.com', 'microsoft': 'microsoft.com', '微软': 'microsoft.com',
    'amazon': 'amazon.com', 'netflix': 'netflix.com', 'openai': 'openai.com', 'chatgpt': 'openai.com',
    'facebook': 'facebook.com', 'twitter': 'twitter.com', 'x': 'x.com', 'instagram': 'instagram.com',
    'youtube': 'youtube.com', 'spotify': 'spotify.com', 'steam': 'store.steampowered.com',
    '知乎': 'zhihu.com', 'zhihu': 'zhihu.com', '抖音': 'douyin.com', 'douyin': 'douyin.com',
    '小红书': 'xiaohongshu.com', 'xiaohongshu': 'xiaohongshu.com',
    '钉钉': 'dingtalk.com', 'dingtalk': 'dingtalk.com', '飞书': 'feishu.cn', 'feishu': 'feishu.cn',
    'notion': 'notion.so', 'figma': 'figma.com', 'slack': 'slack.com', 'dropbox': 'dropbox.com',
    'icloud': 'icloud.com', '小米': 'xiaomi.com', 'xiaomi': 'xiaomi.com',
    '携程': 'ctrip.com', 'ctrip': 'ctrip.com', '美团': 'meituan.com', 'meituan': 'meituan.com',
    '拼多多': 'pinduoduo.com', 'pinduoduo': 'pinduoduo.com', '爱奇艺': 'iqiyi.com', 'iqiyi': 'iqiyi.com',
    '优酷': 'youku.com', 'youku': 'youku.com', 'telegram': 'telegram.org', 'whatsapp': 'whatsapp.com',
    'discord': 'discord.com', 'linkedin': 'linkedin.com', 'adobe': 'adobe.com', 'paypal': 'paypal.com'
  };
  function guessDomain(platform) {
    let p = String(platform || '').trim().toLowerCase();
    p = p.replace(/^https?:\/\//i, '').replace(/^www\./i, '').split('/')[0].split('?')[0];
    if (!p) return '';
    if (PLATFORM_DOMAIN[p]) return PLATFORM_DOMAIN[p];
    if (isReverseDomainPackage(p)) return '';          // 应用包名不是可访问域名
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(p)) return p; // 已是域名
    // 中文名尝试常见后缀
    if (/[\u4e00-\u9fa5]/.test(p)) return ''; // 中文未映射，放弃
    return p + '.com';
  }
  // 从 URL / 域名 提取真实的 hostname（用于请求 favicon，不能用品牌名）
  function hostFromUrl(u) {
    const s = String(u || '').trim();
    if (!s) return '';
    // 反域名式应用包名（如 Android 的 com.tencent.mm）不是可访问域名，直接跳过
    if (isReverseDomainPackage(s)) return '';
    // 纯域名直接返回
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s) && /\.[a-z]{2,}$/i.test(s)) {
      return s.replace(/^www\./i, '').toLowerCase();
    }
    const m = s.match(/^(?:https?:\/\/)?([^\/\s?#]+)/i);
    if (!m) return '';
    const host = m[1].replace(/:\d+$/, '').replace(/^www\./i, '').toLowerCase();
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host) || !/\.[a-z]{2,}$/i.test(host)) return '';
    return host;
  }

  // 解析一条记录可用于拉取图标的域名：
  // 1) url/域名 字段优先，能直接取到 host 就用它
  // 2) 若 url 是应用包名（com.tencent.mm）→ 仅当平台名在已知域名表中命中时才兜底，
  //    避免为未知包名去请求一个猜出来的域名
  // 3) 其他情况按平台名常规兜底
  function resolveIconHost(rawPlatform, platform) {
    const h = hostFromUrl(rawPlatform);
    if (h) return h;
    const nameKey = String(platform || '').trim().toLowerCase();
    if (isReverseDomainPackage(rawPlatform)) {
      return PLATFORM_DOMAIN[nameKey] ? guessDomain(platform) : '';
    }
    return guessDomain(platform);
  }

  async function autoFetchIcon(platform) {
    if (!window.spAPI || !window.spAPI.fetchFavicon) { toast('图标服务不可用'); return; }
    const domain = guessDomain(platform);
    if (!domain) { toast('未能识别平台域名，请手动上传图标'); return; }
    $('f_fetchIcon').textContent = '⏳ 获取中…';
    try {
      const dataUrl = await window.spAPI.fetchFavicon(domain);
      if (dataUrl) {
        setLogoPreview(dataUrl);
        toast('已获取 ' + domain + ' 的图标');
      } else {
        toast('未找到该平台图标，可手动上传');
      }
    } catch { toast('图标获取失败（可能无网络）'); }
    $('f_fetchIcon').textContent = '🌐 自动获取图标';
  }

  /* =========================================================================
   * 版本更新检测
   *
   * 主进程负责请求 GitHub Releases 并缓存结果，这里只做展示与交互。
   * 网络失败一律静默，不打扰用户正常使用。
   * ========================================================================= */
  let updateInfo = null;      // 最近一次检测结果
  let updateBusy = false;

  function fmtVer(v) {
    const s = String(v || '').trim();
    return s ? (s.startsWith('v') ? s : 'v' + s) : '';
  }

  // 侧栏角标：仅在确实有新版本时出现
  function renderUpdateBadge(info) {
    const badge = $('updateBadge');
    if (!badge) return;
    if (info && info.hasUpdate) {
      $('updateBadgeVer').textContent = fmtVer(info.latest);
      badge.style.display = '';
    } else {
      badge.style.display = 'none';
    }
  }

  function renderUpdateResult(info, opts) {
    const box = $('updateResult');
    if (!box) return;
    opts = opts || {};
    box.className = 'update-result';

    if (!info) { box.classList.remove('show'); return; }

    // 网络异常：只在用户手动检查时提示，自动检查完全静默
    if (info.ok === false) {
      if (!opts.manual) { box.classList.remove('show'); return; }
      box.classList.add('show', 'card-err');
      box.innerHTML = `<div class="ur-title">&#9888; 暂时无法检查更新</div>
        <div>可能是网络不可用或 GitHub 访问受限，请稍后重试。当前版本 ${esc(APP_VERSION)}。</div>`;
      return;
    }

    if (info.hasUpdate) {
      box.classList.add('show', 'card-new');
      const notes = (info.notes || '').trim();
      box.innerHTML = `
        <div class="ur-title">&#127881; 发现新版本 ${esc(fmtVer(info.latest))}</div>
        <div>当前版本 ${esc(APP_VERSION)}，最新版本 ${esc(fmtVer(info.latest))}，建议更新以获得最新修复与功能。</div>
        ${notes ? `<div style="margin-top:8px;white-space:pre-wrap;font-size:12px;opacity:.9;max-height:140px;overflow:auto">${esc(notes.slice(0, 400))}</div>` : ''}
        <div class="ur-actions">
          <button class="primary-btn" id="goDownloadBtn">&#128229; 前往下载</button>
          <button class="ghost-btn" id="laterBtn">稍后提醒</button>
        </div>`;
      const go = $('goDownloadBtn');
      if (go) go.onclick = () => {
        if (window.spAPI && window.spAPI.openRelease) window.spAPI.openRelease(info.url);
        else window.open(info.url, '_blank');
      };
      const later = $('laterBtn');
      if (later) later.onclick = () => { box.classList.remove('show'); };
      return;
    }

    // 已是最新版
    box.classList.add('show', 'card-ok');
    box.innerHTML = `<div class="ur-title">&#9989; 已是最新版本</div>
      <div>当前版本 ${esc(APP_VERSION)}，暂无更新。</div>`;
  }

  async function checkUpdate(force) {
    if (updateBusy) return;
    if (!window.spAPI || !window.spAPI.checkUpdate) return;
    updateBusy = true;

    if (force) {
      const btn = $('checkUpdateBtn');
      if (btn) { btn.disabled = true; btn.textContent = '⏳ 检查中…'; }
    }

    try {
      const info = await window.spAPI.checkUpdate(!!force);
      updateInfo = info;
      renderUpdateBadge(info);
      renderUpdateResult(info, { manual: !!force });
    } catch {
      renderUpdateResult({ ok: false }, { manual: !!force });
    } finally {
      updateBusy = false;
      const btn = $('checkUpdateBtn');
      if (btn) { btn.disabled = false; btn.textContent = '🔍 检查更新'; }
    }
  }

  // 启动后延迟自动检查一次（走本地缓存，不频繁打扰 GitHub）
  function autoCheckUpdate() {
    setTimeout(() => { checkUpdate(false); }, 2500);
  }

  // 切换页面：导航点击与「更新角标」跳转共用
  function switchPage(page) {
    if (!page || !$('page-' + page)) return;
    document.querySelectorAll('.nav-item').forEach(n => {
      n.classList.toggle('active', n.dataset.page === page);
    });
    document.querySelectorAll('.page').forEach(p => p.classList.remove('show'));
    $('page-' + page).classList.add('show');

    // 进入密码库时展开二级菜单，切到其它页面时收起
    if (page === 'vault') {
      $('vaultSubmenu').classList.remove('collapsed');
      $('vaultCaret').classList.remove('collapsed');
    } else {
      $('vaultSubmenu').classList.add('collapsed');
      $('vaultCaret').classList.add('collapsed');
    }
    if (page === 'generator') doGenerate();
    if (page === 'username') doGenUsername();
  }

  /* =========================================================================
   * 事件绑定
   * ========================================================================= */
  function bind() {
    $('sideVer').textContent = APP_VERSION;
    $('aboutVer').textContent = APP_VERSION;
    if ($('curVer')) $('curVer').textContent = APP_VERSION;

    // 版本更新：手动检查 + 侧栏角标跳转
    if ($('checkUpdateBtn')) $('checkUpdateBtn').onclick = () => checkUpdate(true);
    if ($('updateBadge')) $('updateBadge').onclick = () => {
      if (updateInfo && updateInfo.url) {
        if (window.spAPI && window.spAPI.openRelease) window.spAPI.openRelease(updateInfo.url);
        else window.open(updateInfo.url, '_blank');
      } else {
        switchPage('settings');
        checkUpdate(true);
      }
    };

    // 锁屏
    $('lockBtn').onclick = handleUnlock;
    $('lockInput').addEventListener('keydown', e => { if (e.key === 'Enter') { if ($('lockInput2').style.display !== 'none') $('lockInput2').focus(); else handleUnlock(); } });
    $('lockInput2').addEventListener('keydown', e => { if (e.key === 'Enter') handleUnlock(); });
    $('lockNowBtn').onclick = lockNow;

    // 导航（密码库点击需兼顾「切换页面」与「展开/收起子菜单」两种意图）
    document.querySelectorAll('.nav-item').forEach(nav => {
      nav.onclick = () => {
        const page = nav.dataset.page;
        const wasActive = nav.classList.contains('active');

        // 点击已激活的「密码库」：仅切换子菜单展开状态，不重置页面
        if (page === 'vault' && wasActive) {
          $('vaultSubmenu').classList.toggle('collapsed');
          $('vaultCaret').classList.toggle('collapsed');
          return;
        }

        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        nav.classList.add('active');
        switchPage(page);
      };
    });

    $('addCatBtn').onclick = addCategory;

    /* ---------------- 密码库多选与批量操作 ---------------- */
    $('multiBtn').onclick = () => setMultiMode(!multiMode);
    $('batchExitBtn').onclick = () => setMultiMode(false);

    $('batchSelectAll').onchange = e => {
      const on = e.target.checked;
      if (on) shownEntries.forEach(r => selectedIds.add(r.id));
      else selectedIds.clear();
      renderVault();
    };

    // 批量移动分类：点击展开菜单
    $('batchMoveBtn').onclick = e => {
      e.stopPropagation();
      const menu = $('batchMenu');
      renderBatchMenu();
      menu.classList.toggle('show');
    };
    // 点击空白处收起批量菜单
    document.addEventListener('click', e => {
      const menu = $('batchMenu');
      if (!menu || !menu.classList.contains('show')) return;
      if (e.target.closest('.batch-move')) return;
      menu.classList.remove('show');
    });

    $('batchDeleteBtn').onclick = batchDelete;

    // 作者链接（用系统浏览器打开）
    const openLink = url => {
      if (window.spAPI && window.spAPI.openExternal) window.spAPI.openExternal(url);
      else {
        const a = document.createElement('a'); a.href = url; a.target = '_blank';
        document.body.appendChild(a); a.click(); a.remove();
      }
    };
    $('authorGithub').onclick = e => { e.preventDefault(); openLink('https://github.com/JohnJHZhang'); };
    $('authorSite').onclick = e => { e.preventDefault(); openLink('https://johnjhzhang.com'); };
    $('aboutGithub').onclick = e => { e.preventDefault(); openLink('https://github.com/JohnJHZhang'); };
    $('aboutSite').onclick = e => { e.preventDefault(); openLink('https://johnjhzhang.com'); };

    // 密码库
    $('addBtn').onclick = () => openEntry(null);
    $('searchInput').oninput = renderVault;
    $('algoFilter').onchange = renderVault;

    // 密码条目弹窗 + Logo
    $('entryCancel').onclick = () => { $('entryModal').classList.remove('show'); resetPastePanel('f'); };
    $('entrySave').onclick = saveEntry;
    $('f_password').oninput = updateFieldStrength;
    $('f_platform').oninput = () => { if (!currentLogo) setLogoPreview('', ($('f_platform').value.trim().charAt(0) || '?').toUpperCase()); };

    // 智能粘贴
    $('f_pasteToggle').onclick = () => {
      const body = $('f_pasteBody');
      const open = body.style.display !== 'none';
      body.style.display = open ? 'none' : 'flex';
      $('f_pasteToggle').textContent = open ? '展开 ▾' : '收起 ▴';
    };
    $('f_pasteParse').onclick = applySmartPaste;
    $('f_pasteClear').onclick = () => resetPastePanel('f');
    bindPastePanel('l_pasteToggle', 'l_pasteBody');
    $('l_pasteParse').onclick = applyPasteLic;
    $('l_pasteClear').onclick = () => resetPastePanel('l');
    bindPastePanel('x_pasteToggle', 'x_pasteBody');
    $('x_pasteParse').onclick = applyPasteExp;
    $('x_pasteClear').onclick = () => resetPastePanel('x');

    // 自动拉取图标
    $('f_fetchIcon').onclick = () => {
      const p = $('f_platform').value.trim();
      if (!p) { toast('请先填写平台 / 网站名称'); $('f_platform').focus(); return; }
      autoFetchIcon(p);
    };
    // 新建分类（弹窗内）
    $('f_newCat').onclick = () => {
      const c = addCategory(false);
      if (c) $('f_category').value = c.id;
    };
    $('f_genBtn').onclick = () => { $('f_password').value = C.generatePassword('random', { length: 16, upper: 1, lower: 1, digits: 1, symbols: 1 }); updateFieldStrength(); };
    // 密码显隐切换（编辑弹窗）
    $('f_pwdEye').onclick = () => {
      const input = $('f_password');
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      $('f_pwdEye').classList.toggle('on', hidden);
      $('f_pwdEye').title = hidden ? '隐藏密码' : '显示密码';
    };
    // 许可证密钥字段显隐切换
    document.querySelectorAll('[data-eye-for]').forEach(btn => {
      btn.onclick = () => {
        const input = $(btn.getAttribute('data-eye-for'));
        if (!input) return;
        const hidden = input.type === 'password';
        input.type = hidden ? 'text' : 'password';
        btn.classList.toggle('on', hidden);
        btn.title = hidden ? '隐藏' : '显示';
      };
    });
    $('f_logoPreview').onclick = () => $('f_logoFile').click();
    $('f_logoUpload').onclick = () => $('f_logoFile').click();
    $('f_logoClear').onclick = () => setLogoPreview('', ($('f_platform').value.trim().charAt(0) || '?').toUpperCase());
    $('f_logoFile').onchange = e => {
      const file = e.target.files[0]; if (!file) return;
      if (file.size > 512 * 1024) { toast('图片请小于 512KB'); return; }
      const reader = new FileReader();
      reader.onload = () => resizeImage(reader.result, 128, dataUrl => setLogoPreview(dataUrl));
      reader.readAsDataURL(file);
      e.target.value = '';
    };

    // 许可证
    $('addLicBtn').onclick = () => openLic(null);
    $('licSearch').oninput = renderLicenses;
    $('licCancel').onclick = () => { $('licModal').classList.remove('show'); resetPastePanel('l'); };
    $('licSave').onclick = saveLic2;
    document.querySelectorAll('[data-copyfield]').forEach(b => b.onclick = () => copy($(b.getAttribute('data-copyfield')).value));

    // 快递
    $('addExpBtn').onclick = () => openExp(null);
    $('expSearch').oninput = renderExpresses;
    $('expCancel').onclick = () => { $('expModal').classList.remove('show'); resetPastePanel('x'); };
    $('expSave').onclick = saveExp2;

    // 查看弹窗
    $('viewClose').onclick = () => $('viewModal').classList.remove('show');
    // 点击遮罩关闭弹窗时同样清空粘贴面板
    document.querySelectorAll('.modal-mask').forEach(m => m.onclick = e => {
      if (e.target !== m) return;
      m.classList.remove('show');
      if (m.id === 'entryModal') resetPastePanel('f');
      if (m.id === 'licModal') resetPastePanel('l');
      if (m.id === 'expModal') resetPastePanel('x');
    });

    // 密码生成器
    document.querySelectorAll('[data-type]').forEach(t => t.onclick = () => setGenType(t.dataset.type));
    $('lenRange').oninput = () => { $('lenVal').textContent = $('lenRange').value; doGenerate(); };
    ['optUpper','optLower','optDigits','optSymbols'].forEach(k => $(k).onchange = doGenerate);
    $('copyGenBtn').onclick = () => copy($('genPwd').textContent);
    $('refreshGenBtn').onclick = doGenerate;

    // 用户名生成器
    document.querySelectorAll('[data-un]').forEach(t => t.onclick = () => setUnStyle(t.dataset.un));
    $('unLenRange').oninput = () => { $('unLenVal').textContent = $('unLenRange').value; doGenUsername(); };
    $('copyUnBtn').onclick = () => copy($('unOut').textContent);
    $('refreshUnBtn').onclick = doGenUsername;

    // 设置
    $('defaultAlgo').onchange = () => { cfg.defaultAlgo = $('defaultAlgo').value; saveCfg(); toast('默认算法已更新'); };
    $('changeLockBtn').onclick = changeLockPassword;
    $('exportBtn').onclick = exportBackup;
    $('importBtn').onclick = () => $('importFile').click();
    $('importFile').onchange = e => { if (e.target.files[0]) importBackup(e.target.files[0]); };
    $('clearBtn').onclick = clearAll;

    // 浏览器密码 CSV 导入
    $('csvImportBtn').onclick = () => $('csvFile').click();
    $('csvFile').onchange = e => {
      const f = e.target.files[0];
      if (f) importBrowserCsv(f);
      e.target.value = '';   // 允许重复选择同一文件
    };

    // 加密 Excel 离线备份
    $('xlExportBtn').onclick = exportEncryptedXlsx;
    $('xlOpenFolderBtn').onclick = () => { if (lastExportPath && window.spAPI) window.spAPI.showItemInFolder(lastExportPath); };
    $('xlPwdEye').onclick = () => {
      const input = $('xlPwd');
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      $('xlPwdEye').classList.toggle('on', hidden);
    };
    // 勾选「复用主密码」时禁用独立密码输入，反之启用
    const syncXlPwdState = () => {
      const useMaster = $('xlUseMaster').checked;
      $('xlPwd').disabled = useMaster;
      $('xlPwd').placeholder = useMaster ? '将复用当前登录主密码' : '设置该 Excel 文件的打开密码';
      if (useMaster) $('xlPwd').value = '';
      $('xlHint').textContent = useMaster
        ? '默认文件名：密码备份_年月日.xlsx（打开密码 = 当前主密码）'
        : '默认文件名：密码备份_年月日.xlsx（使用独立打开密码）';
    };
    $('xlUseMaster').onchange = syncXlPwdState;
    syncXlPwdState();

    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'l' && $('app').classList.contains('show')) {
        e.preventDefault(); lockNow();
      }
    });
  }

  // 图片缩放压缩为正方形
  function resizeImage(dataUrl, size, cb) {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = size; canvas.height = size;
      const ctx = canvas.getContext('2d');
      const side = Math.min(img.width, img.height);
      const sx = (img.width - side) / 2, sy = (img.height - side) / 2;
      ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);
      cb(canvas.toDataURL('image/png'));
    };
    img.onerror = () => cb('');
    img.src = dataUrl;
  }

  /* 启动 */
  window.addEventListener('DOMContentLoaded', () => {
    bind();
    setupLockUI();
  });
})();
