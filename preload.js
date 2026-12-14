'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// 渲染进程安全桥接：只暴露必要能力，不开放 nodeIntegration
contextBridge.exposeInMainWorld('spAPI', {
  // 拉取平台 favicon，返回 dataURL；失败返回空串
  fetchFavicon: (domain) => ipcRenderer.invoke('favicon:fetch', domain),
  // 用系统默认浏览器打开外链
  openExternal: (url) => ipcRenderer.invoke('shell:openExternal', url),
  // 当前平台
  platform: () => ipcRenderer.invoke('app:platform'),
  // 导出加密 Excel 备份（本机生成 + 本机加密 + 本机写盘，无网络）
  exportXlsx: (payload) => ipcRenderer.invoke('backup:exportXlsx', payload),
  // 在文件管理器中定位导出文件
  showItemInFolder: (p) => ipcRenderer.invoke('shell:showItemInFolder', p),
  // 检查 GitHub 版本更新；force=true 时忽略本地缓存
  checkUpdate: (force) => ipcRenderer.invoke('update:check', !!force),
  // 打开 Release 页面（仅允许本项目仓库地址）
  openRelease: (url) => ipcRenderer.invoke('update:open', url),
  // 当前版本与仓库信息
  appInfo: () => ipcRenderer.invoke('app:info')
});
