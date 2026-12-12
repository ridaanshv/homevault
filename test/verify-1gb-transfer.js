'use strict';

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');
const { createSandbox } = require('./attacks/harness');

const PORT = 3192;
const ONE_GB = 1024 * 1024 * 1024;
const CHUNK_SIZE = 16 * 1024 * 1024; // 16 MB
const NUM_CHUNKS = ONE_GB / CHUNK_SIZE; // 64 chunks

async function run() {
  console.log('=== STARTING 1 GB TRANSFER VERIFICATION (THROWAWAY INSTANCE) ===');
  console.log(`Port: ${PORT}`);
  console.log(`Target: 1 GB (${ONE_GB} bytes) in ${NUM_CHUNKS} chunks of ${CHUNK_SIZE / (1024 * 1024)} MB`);

  const sb = await createSandbox({
    port: PORT,
    label: '1GB-Transfer',
    env: {
      MAX_UPLOAD_MB: '2048' // allow up to 2 GB
    }
  });

  try {
    const { cookie } = await sb.login();
    console.log('[Auth] Logged into throwaway sandbox successfully.');

    // 1. Initialize 1 GB chunked upload
    const initRes = await sb.request('/api/uploads/init', {
      method: 'POST',
      csrf: true,
      cookie,
      body: {
        root: 'Files',
        targetFolder: '',
        fileName: 'transfer-1gb.bin',
        totalSize: ONE_GB
      }
    });

    assert.equal(initRes.status, 201, `Init failed with status ${initRes.status}`);
    const uploadId = initRes.json.uploadId;
    console.log(`[Upload] Upload initialized. UploadId: ${uploadId}`);

    // 2. Upload 64 chunks of 16 MB
    const chunkBuf = Buffer.alloc(CHUNK_SIZE, 0xa5);
    const uploadStart = Date.now();

    for (let i = 0; i < NUM_CHUNKS; i++) {
      const offset = i * CHUNK_SIZE;
      const chunkRes = await sb.request(`/api/uploads/${uploadId}/chunk`, {
        method: 'PATCH',
        csrf: true,
        cookie,
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Chunk-Offset': String(offset)
        },
        body: chunkBuf
      });

      assert.equal(chunkRes.status, 200, `Chunk ${i} at offset ${offset} failed with status ${chunkRes.status}`);

      if ((i + 1) % 16 === 0 || i === NUM_CHUNKS - 1) {
        const pct = Math.round(((i + 1) / NUM_CHUNKS) * 100);
        const elapsed = ((Date.now() - uploadStart) / 1000).toFixed(1);
        console.log(`[Upload] Progress: ${i + 1}/${NUM_CHUNKS} chunks (${pct}%) in ${elapsed}s`);
      }
    }

    // 3. Finalize upload
    const completeRes = await sb.request(`/api/uploads/${uploadId}/complete`, {
      method: 'POST',
      csrf: true,
      cookie
    });
    assert.equal(completeRes.status, 200, `Complete failed with status ${completeRes.status}`);
    const uploadDuration = ((Date.now() - uploadStart) / 1000).toFixed(2);
    const uploadMbps = ((ONE_GB / (1024 * 1024)) / uploadDuration).toFixed(1);
    console.log(`[Upload] COMPLETED: 1 GB uploaded in ${uploadDuration}s (${uploadMbps} MB/s)`);

    // Verify on disk
    const targetFile = path.join(sb.dirs.shared, 'transfer-1gb.bin');
    assert.ok(fs.existsSync(targetFile), 'File transfer-1gb.bin must exist on disk');
    const stat = fs.statSync(targetFile);
    assert.equal(stat.size, ONE_GB, `File size on disk is ${stat.size}, expected ${ONE_GB}`);
    console.log(`[Disk] Confirmed file size on disk: ${stat.size} bytes`);

    // 4. Long download test
    console.log('[Download] Starting long download of 1 GB file...');
    const downloadStart = Date.now();

    const downloadResult = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: PORT,
        path: '/api/files/download?root=Files&path=transfer-1gb.bin',
        method: 'GET',
        headers: {
          Cookie: cookie,
          Connection: 'close'
        }
      }, (res) => {
        let bytesReceived = 0;
        let lastLog = Date.now();

        res.on('data', (chunk) => {
          bytesReceived += chunk.length;
          const now = Date.now();
          if (now - lastLog >= 5000 || bytesReceived === ONE_GB) {
            lastLog = now;
            const pct = Math.round((bytesReceived / ONE_GB) * 100);
            const elapsed = ((now - downloadStart) / 1000).toFixed(1);
            console.log(`[Download] Progress: ${(bytesReceived / (1024 * 1024)).toFixed(0)} MB / 1024 MB (${pct}%) in ${elapsed}s`);
          }
        });

        res.on('end', () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            bytesReceived
          });
        });
      });

      req.on('error', reject);
      req.end();
    });

    assert.equal(downloadResult.statusCode, 200, `Download status was ${downloadResult.statusCode}`);
    assert.equal(Number(downloadResult.headers['content-length']), ONE_GB, 'Content-Length header must match 1 GB');
    assert.equal(downloadResult.bytesReceived, ONE_GB, `Downloaded ${downloadResult.bytesReceived} bytes, expected ${ONE_GB}`);

    const downloadDuration = ((Date.now() - downloadStart) / 1000).toFixed(2);
    const downloadMbps = ((ONE_GB / (1024 * 1024)) / downloadDuration).toFixed(1);
    console.log(`[Download] COMPLETED: 1 GB downloaded in ${downloadDuration}s (${downloadMbps} MB/s)`);

    // 5. Clean up the 1 GB file immediately to avoid leaving disk footprint
    fs.unlinkSync(targetFile);
    console.log('[Cleanup] 1 GB test file deleted from sandbox storage.');

    // 6. Verify health check after the heavy transfer
    const health = await sb.request('/health');
    assert.equal(health.status, 200);
    console.log(`[Health] /health responded status ${health.status} (${health.ms.toFixed(1)}ms)`);

    console.log('=== 1 GB CHUNKED UPLOAD & DOWNLOAD TEST PASSED SUCCESSFULLY ===');
  } finally {
    await sb.close();
  }
}

run().catch((err) => {
  console.error('Fatal error during 1 GB transfer test:', err);
  process.exit(1);
});
