// Serves map files (tiles and legends).
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = process.env.MAPS_DIR || '/srv/maps';
const PREFIX = '/maps/';
const TYPES = {
  '.png': 'image/png',
  '.json': 'application/json',
  '.pbf': 'application/x-protobuf',
};

function filePath(url) {
  const [pathname] = url.split('?');
  if (!pathname.startsWith(PREFIX)) return null;
  if (pathname.includes('..') || pathname.includes('\\')) return null;
  // city names contain spaces and accents
  const relative = decodeURIComponent(pathname.slice(PREFIX.length));
  return path.join(ROOT, relative);
}

function sendFile(res, file) {
  const stream = fs.createReadStream(file);
  stream.once('open', () => {
    res.writeHead(200, {
      'Content-Type': TYPES[path.extname(file)] ?? 'application/octet-stream',
      'Cache-Control': 'public, max-age=3600',
    });
    stream.pipe(res);
  });
  stream.once('error', () => {
    if (!res.headersSent) res.writeHead(404);
    res.end();
  });
}

const server = http.createServer((req, res) => {
  let file;
  try {
    file = filePath(req.url);
  } catch {
    file = null;
  }
  if (req.method !== 'GET' || !file) {
    res.writeHead(400).end();
    return;
  }
  sendFile(res, file);
});

server.listen(3105, '127.0.0.1');
