'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { resolveSafePath, isHiddenEntry } = require('./paths');
const { classifyFile } = require('./storage');

const IGNORED_DIRECTORY_NAMES = new Set([
  'node_modules',
  '.git',
  '.trash',
  '$recycle.bin',
  'system volume information',
  '$windows.~tmp',
  'windowsapps',
  'wpsystem',
  'wudownloadcache',
  'steamlibrary',
  'docker',
  '.docker',
  'dockerdesktopwsl',
  'wsl',
  '.wsl',
  'wsl$',
  'lxss'
]);

const VIRTUAL_DISK_EXTENSIONS = new Set([
  '.vhdx',
  '.vhd',
  '.vmdk',
  '.iso',
  '.qcow2',
  '.img',
  '.vdi'
]);

function shouldSkipDirectory(name) {
  if (!name || typeof name !== 'string') return true;
  const lower = name.toLowerCase().trim();
  if (isHiddenEntry(lower)) return true;
  if (IGNORED_DIRECTORY_NAMES.has(lower)) return true;
  const ext = path.extname(lower);
  if (VIRTUAL_DISK_EXTENSIONS.has(ext)) return true;
  return false;
}

function shouldSkipFile(name) {
  if (!name || typeof name !== 'string') return true;
  const lower = name.toLowerCase().trim();
  if (isHiddenEntry(lower)) return true;
  const ext = path.extname(lower);
  if (VIRTUAL_DISK_EXTENSIONS.has(ext)) return true;
  return false;
}

function createSearchIndex(config, logger) {
  const maxEntries = config.searchMaxEntries || 50000;
  // Map key: `${rootName}:${relPath}` -> entry object
  const entries = new Map();
  const watchers = [];
  const pendingTimers = new Map();
  let isIndexing = false;
  let isCapped = false;
  let rescanInterval = null;
  let stopped = false;
  let refreshChain = Promise.resolve();
  const pendingRefreshKeys = new Set();

  function makeKey(rootName, relPath) {
    return `${rootName}:${relPath}`;
  }

  function buildEntry(rootName, relPath, name, stat) {
    const isDirectory = stat.isDirectory();
    const classification = isDirectory
      ? { category: 'folder', inlineAllowed: false, editableText: false }
      : classifyFile(name);
    const slashIdx = relPath.lastIndexOf('/');
    const parentRelPath = slashIdx === -1 ? '' : relPath.slice(0, slashIdx);

    return {
      root: rootName,
      relPath,
      parentRelPath,
      name,
      nameLower: name.toLowerCase(),
      isDirectory,
      size: isDirectory ? 0 : stat.size,
      mtimeMs: Math.floor(stat.mtimeMs),
      category: classification.category,
      inlineAllowed: classification.inlineAllowed,
      editableText: classification.editableText
    };
  }

  async function scanSubtreeAsync(rootName, startRelPath = '', targetMap = entries) {
    let dirResolved;
    try {
      dirResolved = resolveSafePath(config.roots, rootName, startRelPath, { mustExist: true });
    } catch (_) {
      return;
    }

    const queue = [dirResolved];
    const visitedRealPaths = new Set();
    if (dirResolved.absPath) {
      visitedRealPaths.add(dirResolved.absPath.toLowerCase());
    }
    let opsCount = 0;

    while (queue.length > 0 && !stopped) {
      const current = queue.shift();
      opsCount++;

      // Periodically yield to Node event loop so incoming HTTP requests (like /health) are handled immediately
      if (opsCount % 5 === 0) {
        await new Promise((resolve) => setImmediate(resolve));
      }

      let dirents;
      try {
        dirents = fs.readdirSync(current.absPath, { withFileTypes: true });
      } catch (_) {
        continue;
      }

      for (const dirent of dirents) {
        if (stopped) break;
        opsCount++;
        if (opsCount % 100 === 0) {
          await new Promise((resolve) => setImmediate(resolve));
          if (stopped) break;
        }
        const name = dirent.name;

        if (dirent.isDirectory()) {
          if (shouldSkipDirectory(name)) continue;
        } else {
          if (shouldSkipFile(name)) continue;
        }

        const childRel = current.relPath ? `${current.relPath}/${name}` : name;

        let childResolved;
        try {
          childResolved = resolveSafePath(config.roots, rootName, childRel, { mustExist: true });
        } catch (_) {
          continue;
        }

        let stat;
        try {
          stat = fs.statSync(childResolved.absPath);
        } catch (_) {
          continue;
        }

        const key = makeKey(rootName, childResolved.relPath);
        if (!targetMap.has(key) && targetMap.size >= maxEntries) {
          isCapped = true;
          continue;
        }

        const entry = buildEntry(rootName, childResolved.relPath, name, stat);
        targetMap.set(key, entry);

        if (stat.isDirectory()) {
          const childReal = childResolved.absPath ? childResolved.absPath.toLowerCase() : '';
          if (childReal && visitedRealPaths.has(childReal)) {
            continue;
          }
          if (childReal) visitedRealPaths.add(childReal);
          if (targetMap.size < maxEntries) {
            queue.push(childResolved);
          }
        }
      }
    }
  }

  async function refreshPathImmediate(rootName, relPath = '') {
    if (stopped || !config.roots.has(rootName)) return;
    const normRel = String(relPath || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');

    if (!normRel) {
      // Rescan entire root
      const prefix = `${rootName}:`;
      for (const key of entries.keys()) {
        if (key.startsWith(prefix)) {
          entries.delete(key);
        }
      }
      await scanSubtreeAsync(rootName, '', entries);
      return;
    }

    const segments = normRel.split('/').filter(Boolean);
    for (const seg of segments) {
      if (shouldSkipDirectory(seg)) return;
    }

    const exactKey = makeKey(rootName, normRel);
    const childPrefix = `${exactKey}/`;

    // Remove existing entries at or under normRel
    for (const key of entries.keys()) {
      if (key === exactKey || key.startsWith(childPrefix)) {
        entries.delete(key);
      }
    }

    let resolved;
    try {
      resolved = resolveSafePath(config.roots, rootName, normRel, { mustExist: true });
    } catch (_) {
      return;
    }

    let stat;
    try {
      stat = fs.statSync(resolved.absPath);
    } catch (_) {
      return;
    }

    const leafName = resolved.segments[resolved.segments.length - 1];
    if (stat.isDirectory()) {
      if (!shouldSkipDirectory(leafName)) {
        if (entries.size < maxEntries) {
          entries.set(exactKey, buildEntry(rootName, resolved.relPath, leafName, stat));
        } else {
          isCapped = true;
        }
        await scanSubtreeAsync(rootName, resolved.relPath, entries);
      }
    } else {
      if (!shouldSkipFile(leafName)) {
        if (entries.size < maxEntries) {
          entries.set(exactKey, buildEntry(rootName, resolved.relPath, leafName, stat));
        } else {
          isCapped = true;
        }
      }
    }
  }

  async function fullRebuildAsync() {
    if (isIndexing || stopped) return;
    isIndexing = true;
    isCapped = false;

    try {
      for (const rootName of config.roots.keys()) {
        if (stopped) break;
        await scanSubtreeAsync(rootName, '', entries);
      }
    } catch (err) {
      logger.warn('Search index scan encountered an error', { error: err.message });
    } finally {
      isIndexing = false;
    }
  }

  function enqueueWatcherRefresh(rootName, relPath) {
    if (stopped) return;
    const dedupeKey = `${rootName}:${relPath}`;
    if (pendingRefreshKeys.has(dedupeKey)) return;
    pendingRefreshKeys.add(dedupeKey);
    refreshChain = refreshChain
      .then(() => {
        pendingRefreshKeys.delete(dedupeKey);
        if (stopped) return;
        return refreshPathImmediate(rootName, relPath);
      })
      .catch(() => {});
  }

  function watchSingleRoot(rootName) {
    if (stopped || !config.roots.has(rootName)) return;
    const rootInfo = config.roots.get(rootName);
    try {
      const watcher = fs.watch(
        rootInfo.realPath,
        { recursive: true },
        (_eventType, filename) => {
          if (stopped) return;
          const rel = filename ? String(filename).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '') : '';
          if (rel) {
            const segments = rel.split('/').filter(Boolean);
            if (segments.some((seg) => shouldSkipDirectory(seg))) return;
          }

          const timerKey = `${rootName}:${rel}`;
          if (pendingTimers.has(timerKey)) {
            clearTimeout(pendingTimers.get(timerKey));
          }
          const delayMs = rel ? 60 : 250;
          const timer = setTimeout(() => {
            pendingTimers.delete(timerKey);
            enqueueWatcherRefresh(rootName, rel);
            if (rel) {
              const parentIdx = rel.lastIndexOf('/');
              const parentRel = parentIdx === -1 ? '' : rel.slice(0, parentIdx);
              if (parentRel !== rel) {
                enqueueWatcherRefresh(rootName, parentRel);
              }
            }
          }, delayMs);
          if (timer.unref) timer.unref();
          pendingTimers.set(timerKey, timer);
        }
      );
      watcher.on('error', () => {});
      watchers.push(watcher);
    } catch (err) {
      logger.warn('Recursive fs.watch unavailable on root, relying on periodic rescan', {
        root: rootName,
        error: err.message
      });
    }
  }

  function startWatchers() {
    for (const rootName of config.roots.keys()) {
      watchSingleRoot(rootName);
    }

    if (config.searchRescanMs > 0) {
      rescanInterval = setInterval(() => {
        fullRebuildAsync().catch(() => {});
      }, config.searchRescanMs);
      if (rescanInterval.unref) rescanInterval.unref();
    }
  }

  function search(rawQuery, limit = 100) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!q) {
      return {
        indexing: isIndexing,
        totalIndexed: entries.size,
        capped: isCapped,
        results: []
      };
    }

    const matched = [];
    const maxResults = Math.min(Math.max(Number(limit) || 100, 1), 500);

    for (const item of entries.values()) {
      if (item.nameLower.includes(q)) {
        matched.push(item);
        if (matched.length >= maxResults) break;
      }
    }

    matched.sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      const aStarts = a.nameLower.startsWith(q) ? 0 : 1;
      const bStarts = b.nameLower.startsWith(q) ? 0 : 1;
      if (aStarts !== bStarts) return aStarts - bStarts;
      return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
    });

    return {
      indexing: isIndexing,
      totalIndexed: entries.size,
      capped: isCapped,
      results: matched
    };
  }

  async function reloadRoots() {
    if (stopped) return;
    for (const w of watchers) {
      try {
        w.close();
      } catch (_) {}
    }
    watchers.length = 0;

    // Prune entries belonging to roots that are no longer configured
    for (const key of Array.from(entries.keys())) {
      const colonIdx = key.indexOf(':');
      const rootName = colonIdx === -1 ? key : key.slice(0, colonIdx);
      if (!config.roots.has(rootName)) {
        entries.delete(key);
      }
    }

    for (const rootName of config.roots.keys()) {
      watchSingleRoot(rootName);
    }

    // Scan all current roots so newly added roots are immediately indexed
    for (const rootName of config.roots.keys()) {
      if (stopped) break;
      await scanSubtreeAsync(rootName, '', entries);
    }
  }

  function stop() {
    stopped = true;
    for (const w of watchers) {
      try {
        w.close();
      } catch (_) {}
    }
    watchers.length = 0;
    for (const t of pendingTimers.values()) {
      clearTimeout(t);
    }
    pendingTimers.clear();
    if (rescanInterval) {
      clearInterval(rescanInterval);
      rescanInterval = null;
    }
  }

  // Trigger initial scan asynchronously and start watchers
  fullRebuildAsync().catch(() => {});
  startWatchers();

  return {
    search,
    refreshPathImmediate,
    watchSingleRoot,
    fullRebuildAsync,
    reloadRoots,
    stop
  };
}

module.exports = {
  createSearchIndex
};
