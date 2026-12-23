'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('pqcRadar', {
  scanTls: (targetsText) => ipcRenderer.invoke('scan-tls', targetsText),
  listProcesses: () => ipcRenderer.invoke('proc-list'),
  inspectProcess: (query, probeNet) => ipcRenderer.invoke('proc-inspect', { query, probeNet }),
  startProcessWatch: (query) => ipcRenderer.invoke('proc-watch-start', query),
  stopProcessWatch: () => ipcRenderer.invoke('proc-watch-stop'),
  onProcessWatchUpdate: (cb) => {
    ipcRenderer.removeAllListeners('proc-watch-update');
    ipcRenderer.on('proc-watch-update', (_ev, data) => cb(data));
  },
  runSystemAudit: () => ipcRenderer.invoke('system-audit'),
  pickFolder: () => ipcRenderer.invoke('pick-folder'),
  scanCodeDir: (dirPath) => ipcRenderer.invoke('code-scan', dirPath),
  exportCbom: (payload) => ipcRenderer.invoke('export-cbom', payload),
  exportPdf: (payload) => ipcRenderer.invoke('export-pdf', payload),
  openExternal: (url) => ipcRenderer.invoke('open-external', url)
});