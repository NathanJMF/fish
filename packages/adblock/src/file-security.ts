import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const IS_POSIX = process.platform !== 'win32';

function getWindowsCurrentPrincipal(): string {
  const username = process.env.USERNAME || os.userInfo().username;
  const domain = process.env.USERDOMAIN;
  if (domain && domain.trim().length > 0 && !username.includes('\\')) {
    return `${domain}\\${username}`;
  }
  return username;
}

/**
 * Applies owner-only NTFS permissions on Windows using `icacls`:
 * - Directories receive `(OI)(CI)F` so existing & newly created children inherit owner-only access.
 * - Files receive explicit owner-only `F`.
 */
function applyWindowsOwnerOnlyAclSync(targetPath: string): void {
  if (IS_POSIX) {
    return;
  }

  const stat = fs.lstatSync(targetPath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to apply ACL to symlink or reparse point: ${targetPath}`);
  }

  const permissionSpec = stat.isDirectory() ? '(OI)(CI)F' : 'F';
  const primaryPrincipal = getWindowsCurrentPrincipal();
  const fallbackPrincipal = os.userInfo().username;

  try {
    execFileSync(
      'icacls',
      [targetPath, '/inheritance:r', '/grant:r', `${primaryPrincipal}:${permissionSpec}`],
      { windowsHide: true, stdio: 'pipe' },
    );
  } catch (primaryErr) {
    if (fallbackPrincipal !== primaryPrincipal) {
      execFileSync(
        'icacls',
        [targetPath, '/inheritance:r', '/grant:r', `${fallbackPrincipal}:${permissionSpec}`],
        { windowsHide: true, stdio: 'pipe' },
      );
      return;
    }
    throw new Error(
      `Failed to apply owner-only NTFS ACL on "${targetPath}": ${
        primaryErr instanceof Error ? primaryErr.message : String(primaryErr)
      }`,
    );
  }
}

/**
 * Ensures a directory exists and is NOT a symlink/reparse point.
 * On POSIX, enforces `0700` owner-only permissions and verifies uid ownership.
 */
export function ensureSecureDirectory(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });

  const stat = fs.lstatSync(dirPath);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Refusing insecure directory (symlink or non-directory): ${dirPath}`);
  }

  if (IS_POSIX) {
    const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
    if (currentUid !== null && stat.uid !== currentUid) {
      throw new Error(`Refusing directory owned by uid ${stat.uid} (expected ${currentUid})`);
    }
    fs.chmodSync(dirPath, 0o700);
  } else {
    applyWindowsOwnerOnlyAclSync(dirPath);
  }
}

/**
 * Atomically writes binary data to `filePath` via a sibling temp file + `renameSync`.
 *
 * Security invariants:
 * - Rejects symlinks on both parent directory and existing target path (`lstatSync`).
 * - On POSIX, uses `O_NOFOLLOW` + `0600` mode + uid check.
 */
export function writeFileAtomicSecure(filePath: string, data: Uint8Array): void {
  const dirPath = path.dirname(filePath);
  ensureSecureDirectory(dirPath);

  try {
    const existing = fs.lstatSync(filePath);
    if (existing.isSymbolicLink() || existing.isDirectory()) {
      throw new Error(`Refusing to overwrite symlink or directory: ${filePath}`);
    }
    if (IS_POSIX) {
      const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
      if (currentUid !== null && existing.uid !== currentUid) {
        throw new Error(`Refusing to overwrite file owned by uid ${existing.uid}`);
      }
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT') {
      throw err;
    }
  }

  const tempName = `.${path.basename(filePath)}.tmp-${process.pid}-${randomBytes(6).toString('hex')}`;
  const tempPath = path.join(dirPath, tempName);

  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (IS_POSIX && typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);

  let fd: number | null = null;
  try {
    fd = fs.openSync(tempPath, openFlags, 0o600);
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    if (IS_POSIX) {
      fs.chmodSync(tempPath, 0o600);
    } else {
      applyWindowsOwnerOnlyAclSync(tempPath);
    }

    fs.renameSync(tempPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error on cleanup
      }
    }
    try {
      fs.rmSync(tempPath, { force: true });
    } catch {
      // Ignore cleanup error
    }
    throw err;
  }
}

export interface SecureReadResult {
  readonly data: Uint8Array;
  readonly mtimeMs: number;
}

/**
 * Securely reads a binary cache file if it exists, is a regular non-symlink file,
 * is owned by the current user on POSIX (`O_NOFOLLOW` + uid check), and does not exceed `maxBytes`.
 * Returns `null` if the file does not exist or fails any security/size check.
 */
export function readFileSecureIfValid(filePath: string, maxBytes: number): SecureReadResult | null {
  try {
    const dirPath = path.dirname(filePath);
    const dirStat = fs.lstatSync(dirPath);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return null;
    }

    const lstat = fs.lstatSync(filePath);
    if (lstat.isSymbolicLink() || !lstat.isFile()) {
      return null;
    }
    if (lstat.size <= 0 || lstat.size > maxBytes) {
      return null;
    }

    if (IS_POSIX) {
      const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
      if (currentUid !== null && lstat.uid !== currentUid) {
        return null;
      }
      // Reject group/world writable cache files on POSIX
      if ((lstat.mode & 0o022) !== 0) {
        return null;
      }
    }

    const openFlags =
      fs.constants.O_RDONLY |
      (IS_POSIX && typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0);

    const fd = fs.openSync(filePath, openFlags);
    try {
      const fstat = fs.fstatSync(fd);
      if (!fstat.isFile() || fstat.size <= 0 || fstat.size > maxBytes) {
        return null;
      }
      if (IS_POSIX) {
        const currentUid = typeof process.getuid === 'function' ? process.getuid() : null;
        if (currentUid !== null && fstat.uid !== currentUid) {
          return null;
        }
      }
      const buffer = Buffer.allocUnsafe(fstat.size);
      let offset = 0;
      while (offset < fstat.size) {
        const bytesRead = fs.readSync(fd, buffer, offset, fstat.size - offset, offset);
        if (bytesRead <= 0) {
          break;
        }
        offset += bytesRead;
      }
      const slice = offset === fstat.size ? buffer : buffer.subarray(0, offset);
      return {
        data: new Uint8Array(slice.buffer, slice.byteOffset, slice.byteLength),
        mtimeMs: fstat.mtimeMs,
      };
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}
