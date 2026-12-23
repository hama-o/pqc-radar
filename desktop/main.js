'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const fs = require('fs');

const { scanEndpoint } = require('../src/engine/tlsProbe');
const { listActiveProcesses, inspectProcess, watchProcess } = require('../src/engine/processProbe');
const { runSystemAudit } = require('../src/engine/systemAudit');
const { scanDirectory } = require('../src/engine/codeScan');
const { buildCbom } = require('../src/engine/cbomExport');
const { buildReportHtml } = require('../src/engine/pdfExport');

let mainWin = null;
let stopCurrentWatch = null;

function createWindow() {
  mainWin = new BrowserWindow({
    width: 1220,
    height: 790,
    minWidth: 980,
    minHeight: 640,
    backgroundColor: '#0b1120',
    title: 'PQC-Radar — Post-Quantum Cryptography Discovery',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      devTools: !app.isPackaged
    }
  });

  mainWin.setMenuBarVisibility(false);

  if (app.isPackaged) {
    mainWin.webContents.on('before-input-event', (event, input) => {
      const key = input.key.toLowerCase();
      if (key === 'f12' || (input.control && input.shift && ['i', 'j', 'c'].includes(key))) {
        event.preventDefault();
      }
    });
  }

  mainWin.loadFile(path.join(__dirname, 'index.html'));
  mainWin.on('closed', () => {
    if (stopCurrentWatch) { stopCurrentWatch(); stopCurrentWatch = null; }
    mainWin = null;
  });
}

app.whenReady().then(() => {
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (stopCurrentWatch) { stopCurrentWatch(); stopCurrentWatch = null; }
  if (process.platform !== 'darwin') app.quit();
});

ipcMain.handle('scan-tls', async (_ev, targetsText) => {
  const targets = String(targetsText || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
  const results = [];
  for (const t of targets) results.push(await scanEndpoint(t));
  return results;
});

ipcMain.handle('proc-list', async () => await listActiveProcesses());
ipcMain.handle('proc-inspect', async (_ev, { query, probeNet }) => await inspectProcess(query, { probeNet: Boolean(probeNet) }));

ipcMain.handle('proc-watch-start', async (_ev, query) => {
  if (stopCurrentWatch) { stopCurrentWatch(); stopCurrentWatch = null; }
  stopCurrentWatch = watchProcess(query, (update) => {
    if (mainWin && !mainWin.isDestroyed()) mainWin.webContents.send('proc-watch-update', update);
  }, 500);
  return { watching: true };
});

ipcMain.handle('proc-watch-stop', async () => {
  if (stopCurrentWatch) { stopCurrentWatch(); stopCurrentWatch = null; }
  return { watching: false };
});

ipcMain.handle('system-audit', async () => await runSystemAudit());

ipcMain.handle('pick-folder', async () => {
  const { canceled, filePaths } = await dialog.showOpenDialog({
    title: 'Select Project or Certificates Folder to Scan',
    properties: ['openDirectory']
  });
  return canceled || !filePaths.length ? null : filePaths[0];
});

ipcMain.handle('code-scan', async (_ev, dirPath) => scanDirectory(dirPath));

ipcMain.handle('export-cbom', async (_ev, payload) => {
  const cbom = buildCbom(payload);
  const { canceled, filePath } = await dialog.showSaveDialog({
    title: 'Export CycloneDX 1.6 CBOM',
    defaultPath: `pqc-radar-${payload.sourceType || 'all'}.cbom.json`,
    filters: [{ name: 'CycloneDX CBOM JSON', extensions: ['json'] }]
  });
  if (canceled || !filePath) return { saved: false };
  fs.writeFileSync(filePath, JSON.stringify(cbom, null, 2), 'utf8');
  return { saved: true, filePath, count: cbom.components.length };
});

ipcMain.handle('export-pdf', async (_ev, payload) => {
  const { canceled, filePath } = await dialog.showSaveDialog({
    title: 'Export Executive PDF Report',
    defaultPath: `pqc-radar-report.pdf`,
    filters: [{ name: 'PDF Document', extensions: ['pdf'] }]
  });
  if (canceled || !filePath) return { saved: false };

  const html = buildReportHtml(payload);
  const printWin = new BrowserWindow({ show: false, webPreferences: { offscreen: true } });
  try {
    await printWin.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`);
    const pdfBuffer = await printWin.webContents.printToPDF({
      pageSize: 'A4',
      printBackground: true,
      margins: { marginType: 'default' }
    });
    fs.writeFileSync(filePath, pdfBuffer);
    return { saved: true, filePath };
  } finally {
    printWin.destroy();
  }
});

ipcMain.handle('open-external', async (_ev, url) => {
  if (String(url).startsWith('https://')) await shell.openExternal(url);
});