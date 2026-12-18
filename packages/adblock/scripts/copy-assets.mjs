#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PACKAGE_DIR = path.resolve(__dirname, '..');
const SRC_ASSETS_DIR = path.join(PACKAGE_DIR, 'assets');
const DIST_DIR = path.join(PACKAGE_DIR, 'dist');
const DIST_ASSETS_DIR = path.join(DIST_DIR, 'assets');

const REQUIRED_ASSETS = ['malware-engine.bin', 'ads-engine.bin'];

function main() {
  fs.mkdirSync(DIST_ASSETS_DIR, { recursive: true });

  for (const filename of REQUIRED_ASSETS) {
    const srcPath = path.join(SRC_ASSETS_DIR, filename);
    const dstPath = path.join(DIST_ASSETS_DIR, filename);

    if (!fs.existsSync(srcPath)) {
      throw new Error(
        `Missing required snapshot asset: ${srcPath}. Run "pnpm --filter @fish/adblock build:snapshots" first.`,
      );
    }

    const stat = fs.statSync(srcPath);
    if (!stat.isFile() || stat.size === 0) {
      throw new Error(`Invalid or empty snapshot asset: ${srcPath}`);
    }

    fs.copyFileSync(srcPath, dstPath);
  }

  const refreshWorkerJs = path.join(DIST_DIR, 'refresh-worker.js');
  if (!fs.existsSync(refreshWorkerJs)) {
    throw new Error(`Expected compiled refresh worker at ${refreshWorkerJs}`);
  }
}

main();
