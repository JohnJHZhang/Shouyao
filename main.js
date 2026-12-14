'use strict';

const { app, BrowserWindow, Menu, shell, dialog, ipcMain } = require('electron');
const https = require('https');
const path = require('path');
const fs = require('fs');

const IS_MAC = process.platform === 'darwin';
const IS_WIN = process.platform === 'win32';

/* =========================================================================
 * 数据目录
 *
 * Electron 默认把 userData 放在 `<appData>/<name>`，其中 name 取自
 * package.json 的 name 字段（旧版为 securepass，全小写）。
 * 更名后若沿用默认行为，老用户的本地密码库会「凭空消失」——数据其实
 * 还在旧目录里，只是新版本去读了一个新目录。
 *
 * 因此这里把数据目录固定为 ASCII 的 Shouyao，与显示名、包名解耦：
 * 以后再改中文名/英文名，本地数据都不会搬家。
 * 同时首次启动时从旧 SecurePass 目录整体迁移一次。
 * ========================================================================= */
const DATA_DIR_NAME = 'Shouyao';

// 旧目录可能的写法：Electron 用 package.json 的 name（securepass），
// 历史版本或手工改名还可能留下 SecurePass / securepass_* 等变体。
// macOS 默认不区分大小写，但区分大小写的磁盘与 Linux 上必须逐个比对。
const LEGACY_DATA_DIR_NAMES = ['securepass', 'SecurePass', 'Securepass', 'Securepass-Cross', 'Shouyao-Cross'];

function copyDirSync(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, ent.name);
    const d = path.join(dest, ent.name);
    if (ent.isDirectory()) copyDirSync(s, d);
    else if (ent.isSymbolicLink()) {
      try { fs.symlinkSync(fs.readlinkSync(s), d); } catch { /* 忽略单个软链失败 */ }
    } else {
      fs.copyFileSync(s, d);
    }
  }
}

// 在 appData 下按候选名找出真实存在的旧目录（区分大小写逐个尝试）
function findLegacyDir(appData) {
  let names = [];
  try { names = fs.readdirSync(appData); } catch { return ''; }
  // 精确匹配优先，顺序即优先级：'securepass'（Electron 实际使用的
  // package.json name）排在首位，避免多个变体并存时选中了非主目录
  for (const cand of LEGACY_DATA_DIR_NAMES) {
    if (names.includes(cand)) return path.join(appData, cand);
  }
  // 全不精确命中时，再忽略大小写兜底（覆盖 SECUREPASS 等手改变体）
  const lower = new Set(LEGACY_DATA_DIR_NAMES.map(n => n.toLowerCase()));
  for (const n of names) {
    if (lower.has(n.toLowerCase())) return path.join(appData, n);
  }
  return '';
}

function setupDataDir() {
  // 固定应用名，保证 app.getName() 与 userData 都是 ASCII
  app.setName(DATA_DIR_NAME);

  const appData = app.getPath('appData');
  const target = path.join(appData, DATA_DIR_NAME);
  const legacy = findLegacyDir(appData);
  const samePath = legacy && path.resolve(legacy) === path.resolve(target);

  // 仅在「旧目录存在、新目录不存在」时迁移，避免覆盖用户已有数据
  try {
    if (legacy && !samePath && !fs.existsSync(target)) {
      try {
        // 同一磁盘内 rename 近似原子操作，最快且不产生副本
        fs.renameSync(legacy, target);
        console.log(`[data] 已迁移本地数据目录：${legacy} → ${target}`);
      } catch (renameErr) {
        // 跨卷或被占用时退回复制，复制成功后才算迁移完成
        console.warn(`[data] 目录重命名失败（${renameErr.code || renameErr.message}），改为复制`);
        copyDirSync(legacy, target);
        console.log(`[data] 已复制本地数据到：${target}（原目录保留）`);
      }
    } else if (legacy && fs.existsSync(target)) {
      console.log(`[data] 目标目录已存在，跳过迁移：${target}`);
    }
  } catch (err) {
    // 迁移失败不应阻塞启动，但要留下明确日志便于排查
    console.error(`[data] 数据目录迁移失败：${err.message}`);
  }

  app.setPath('userData', target);
}

setupDataDir();

let mainWindow = null;

// 默认备份文件名：密码备份_YYYY-MM-DD.xlsx
function defaultBackupName() {
  const d = new Date();
  const p = n => String(n).padStart(2, '0');
  return `密码备份_${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}.xlsx`;
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 980,
    height: 680,
    minWidth: 820,
    minHeight: 560,
    show: false,
    backgroundColor: '#f3f7fd',
    // macOS 保留原生交通灯 + 内嵌标题栏；Windows 用系统默认标题栏
    titleBarStyle: IS_MAC ? 'hiddenInset' : 'default',
    // 交通灯固定在左上，渲染层为它预留空间，避免压住 logo/品牌文字
    ...(IS_MAC ? { trafficLightPosition: { x: 16, y: 16 } } : {}),
    icon: IS_WIN
      ? path.join(__dirname, 'assets', 'icon.ico')
      : path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'));
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });

  // 外部链接用系统浏览器打开
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

/* ================= IPC ================= */

// 用系统默认浏览器打开外链（作者主页等）
ipcMain.handle('shell:openExternal', async (_e, url) => {
  try {
    if (/^https?:\/\//i.test(url || '')) await shell.openExternal(url);
    return true;
  } catch { return false; }
});

ipcMain.handle('app:platform', () => process.platform);

/* ---------------- 加密 Excel 离线备份 ---------------- */
// 生成 xlsx（内存 Buffer）→ 用 officecrypto-tool 做 Excel 内置文档加密 → 写盘
// 全程本机完成，不发起任何网络请求
ipcMain.handle('backup:exportXlsx', async (_e, payload) => {
  const { rows, sheetName, password, defaultName, headers } = payload || {};
  if (!Array.isArray(rows) || rows.length === 0) {
    return { ok: false, stage: 'data', message: '没有可导出的数据' };
  }
  if (!password) {
    return { ok: false, stage: 'password', message: '缺少备份打开密码' };
  }

  // 1) 让用户选择保存位置
  let savePath;
  try {
    const res = await dialog.showSaveDialog(mainWindow, {
      title: '导出加密 Excel 备份',
      defaultPath: path.join(app.getPath('documents'), defaultName || defaultBackupName()),
      filters: [{ name: 'Excel 工作簿', extensions: ['xlsx'] }],
      properties: ['createDirectory', 'showOverwriteConfirmation']
    });
    if (res.canceled || !res.filePath) return { ok: false, stage: 'cancel', message: '已取消导出' };
    savePath = res.filePath.toLowerCase().endsWith('.xlsx') ? res.filePath : res.filePath + '.xlsx';
  } catch (err) {
    return { ok: false, stage: 'dialog', message: '无法打开保存对话框：' + err.message };
  }

  // 2) 生成明文 xlsx（内存中）
  let plainBuf;
  try {
    const ExcelJS = require('exceljs');
    const wb = new ExcelJS.Workbook();
    wb.creator = '守钥 Shouyao';
    wb.created = new Date();
    const ws = wb.addWorksheet(sheetName || '账号备份', {
      views: [{ state: 'frozen', ySplit: 1 }]
    });

    const cols = headers || [];
    ws.columns = cols.map(c => ({ header: c.header, key: c.key, width: c.width || 20 }));
    // 表头样式
    ws.getRow(1).font = { bold: true, color: { argb: 'FFFFFFFF' }, size: 11 };
    ws.getRow(1).fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF2F74D0' } };
    ws.getRow(1).alignment = { vertical: 'middle', horizontal: 'center' };
    ws.getRow(1).height = 22;

    rows.forEach(r => ws.addRow(r));
    // 所有单元格按文本显示，避免密码里的 = + - @ 被当成公式
    ws.eachRow((row, i) => {
      if (i === 1) return;
      row.eachCell(cell => {
        cell.numFmt = '@';
        cell.alignment = { vertical: 'middle', wrapText: false };
      });
    });
    ws.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: Math.max(cols.length, 1) } };

    plainBuf = await wb.xlsx.writeBuffer();
  } catch (err) {
    return { ok: false, stage: 'build', message: '生成表格失败：' + err.message };
  }

  // 3) Excel 内置文档加密（ECMA-376 agile encryption）
  let encBuf;
  try {
    const officeCrypto = require('officecrypto-tool');
    encBuf = await officeCrypto.encrypt(plainBuf, { password });
    if (!encBuf || !encBuf.length) throw new Error('加密结果为空');
  } catch (err) {
    return { ok: false, stage: 'encrypt', message: '文档加密失败：' + err.message };
  }

  // 4) 写盘（区分占用 / 权限 / 磁盘空间等异常）
  try {
    fs.writeFileSync(savePath, encBuf);
  } catch (err) {
    const map = {
      EACCES: '没有写入权限，请换一个保存位置（如「下载」文件夹）',
      EPERM: '文件被系统或其它程序占用，请关闭 Excel 后重试',
      EBUSY: '文件正被其它程序占用，请关闭该文件后重试',
      ENOSPC: '磁盘空间不足，请清理后重试',
      EROFS: '目标磁盘为只读，请换一个位置'
    };
    return {
      ok: false,
      stage: 'write',
      code: err.code || '',
      message: (map[err.code] || '写入文件失败：' + err.message)
    };
  }

  return {
    ok: true,
    path: savePath,
    name: path.basename(savePath),
    bytes: encBuf.length,
    plainBytes: plainBuf.length,
    count: rows.length
  };
});

// 导出后在文件管理器中定位文件
ipcMain.handle('shell:showItemInFolder', async (_e, p) => {
  try { if (p && fs.existsSync(p)) { shell.showItemInFolder(p); return true; } return false; }
  catch { return false; }
});

// 自动拉取平台图标：优先 duckduckgo favicon 服务，失败回退站点 /favicon.ico
// 只按域名请求公开图标，不上传任何用户数据
function fetchBinary(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 3) return reject(new Error('too many redirects'));
    const req = https.get(url, {
      headers: { 'User-Agent': 'Mozilla/5.0 (Shouyao Desktop)', 'Accept': 'image/*,*/*' },
      timeout: 6000
    }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        const next = new URL(res.headers.location, url).toString();
        return fetchBinary(next, redirects + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('HTTP ' + res.statusCode)); }
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ buffer: Buffer.concat(chunks), type: res.headers['content-type'] || '' }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

ipcMain.handle('favicon:fetch', async (_e, domain) => {
  const d = String(domain || '').trim().toLowerCase();
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d)) return '';
  const candidates = [
    `https://icons.duckduckgo.com/ip3/${d}.ico`,
    `https://${d}/favicon.ico`
  ];
  for (const url of candidates) {
    try {
      const { buffer, type } = await fetchBinary(url);
      if (!buffer.length || buffer.length > 2 * 1024 * 1024) continue;
      // 简单过滤 HTML 错误页
      const head = buffer.slice(0, 16).toString('utf8').toLowerCase();
      if (head.includes('<html') || head.includes('<!doctype')) continue;
      let mime = type.split(';')[0].trim();
      if (!mime.startsWith('image/')) mime = 'image/png';
      return `data:${mime};base64,${buffer.toString('base64')}`;
    } catch { /* 试下一个来源 */ }
  }
  return '';
});

function showAbout() {
  dialog.showMessageBox(mainWindow, {
    type: 'info',
    title: '关于 守钥',
    message: `守钥 · Shouyao  ${app.getVersion()}`,
    detail: [
      '本地加密账号密码管家',
      '支持 AES-256 / SM4 / DES',
      '',
      '作者：©JohnJHZhang',
      'GitHub：github.com/JohnJHZhang',
      '网站：johnjhzhang.com',
      `运行平台：${process.platform} ${process.arch}`,
      '',
      '账号数据仅保存在本机，不上传服务器。'
    ].join('\n'),
    buttons: ['好']
  });
}

// 跨平台菜单：macOS 用 appMenu，Windows 用「文件」菜单承载关于/退出
function buildMenu() {
  const appMenu = IS_MAC
    ? [{
        role: 'appMenu',
        label: '守钥',
        submenu: [
          { label: '关于 守钥', click: showAbout },
          { type: 'separator' },
          { role: 'services', label: '服务' },
          { type: 'separator' },
          { role: 'hide', label: '隐藏 守钥' },
          { role: 'hideOthers', label: '隐藏其他' },
          { role: 'unhide', label: '显示全部' },
          { type: 'separator' },
          { role: 'quit', label: '退出 守钥' }
        ]
      }]
    : [{
        label: '文件',
        submenu: [
          { label: '关于 守钥', click: showAbout },
          { type: 'separator' },
          { role: 'quit', label: '退出' }
        ]
      }];

  const template = [
    ...appMenu,
    { label: '编辑', submenu: [
      { role: 'undo', label: '撤销' },
      { role: 'redo', label: '重做' },
      { type: 'separator' },
      { role: 'cut', label: '剪切' },
      { role: 'copy', label: '复制' },
      { role: 'paste', label: '粘贴' },
      { role: 'selectAll', label: '全选' }
    ]},
    { label: '视图', submenu: [
      { role: 'reload', label: '重新加载' },
      { role: 'toggleDevTools', label: '开发者工具' },
      { type: 'separator' },
      { role: 'resetZoom', label: '实际大小' },
      { role: 'zoomIn', label: '放大' },
      { role: 'zoomOut', label: '缩小' },
      { type: 'separator' },
      { role: 'togglefullscreen', label: '全屏' }
    ]}
  ];

  if (IS_MAC) template.push({ role: 'windowMenu', label: '窗口' });

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// 单实例：避免多开导致本地密码库并发写入
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(() => {
    buildMenu();
    createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on('window-all-closed', () => {
    if (!IS_MAC) app.quit();
  });
}
