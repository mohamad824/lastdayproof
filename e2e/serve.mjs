#!/usr/bin/env node
// Tiny static server for the local e2e harness (127.0.0.1 only).
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.E2E_PORT || 4173);
const types = { '.html': 'text/html', '.js': 'text/javascript' };
createServer(async (req, res) => {
  const path = req.url === '/' ? '/index.html' : req.url.split('?')[0];
  const file = normalize(join(here, path));
  if (!file.startsWith(here)) { res.writeHead(403).end(); return; }
  try {
    const body = await readFile(file);
    res.writeHead(200, {
      'content-type': types[file.slice(file.lastIndexOf('.'))] ||
        'application/octet-stream',
    }).end(body);
  } catch { res.writeHead(404).end('not found'); }
}).listen(port, '127.0.0.1', () =>
  console.log(`e2e harness http://127.0.0.1:${port}`));
