import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface SensitiveFsOptions {
  /**
   * On Windows, skip running `icacls` to restrict NTFS ACLs.
   * Intended ONLY for isolated unit tests when testing non-ACL logic.
   * Defaults to `false` (always enforce NTFS owner-only ACLs on Windows).
   */
  skipWindowsAcl?: boolean;
  /**
   * On POSIX, verify that existing sensitive files have no group/other permission bits (`mode & 0o077 === 0`)
   * when reading. Defaults to `true`.
   */
  strictPosixPermissions?: boolean;
}

const POSIX_FILE_MODE = 0o600;
const POSIX_DIR_MODE = 0o700;

function isPosixPlatform(): boolean {
  return process.platform !== 'win32';
}

function getWindowsCurrentPrincipal(): string {
  const username = process.env.USERNAME || os.userInfo().username;
  const domain = process.env.USERDOMAIN;
  if (domain && domain.trim().length > 0 && !username.includes('\\')) {
    return `${domain}\\${username}`;
  }
  return username;
}

/**
 * Throws if `targetPath` exists and is a symbolic link or Windows junction/reparse point.
 * Does nothing if `targetPath` does not exist (`ENOENT`).
 */
export function assertNotSymlinkOrReparseSync(targetPath: string): void {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return;
    }
    throw err;
  }

  if (stats.isSymbolicLink()) {
    throw new Error(`Refusing to access symlink or reparse point at sensitive path: ${targetPath}`);
  }
}

/**
 * Verifies that none of the existing path components from `targetPath` upward
 * (up to the nearest existing ancestor) are symlinks.
 */
function assertPathAncestorsNotSymlinkSync(targetPath: string): void {
  const resolved = path.resolve(targetPath);
  const root = path.parse(resolved).root;
  let current = resolved;

  while (current !== root && current.length > root.length) {
    assertNotSymlinkOrReparseSync(current);
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
}

/**
 * Applies owner-only NTFS permissions on Windows using `icacls`:
 * - On directories: disables inheritance and grants inheritable full control `(OI)(CI)F`
 *   exclusively to the current user so existing and newly created files inherit access cleanly.
 * - On files: disables inheritance and grants explicit full control `F` exclusively to the current user.
 */
export function applyWindowsOwnerOnlyAclSync(
  targetPath: string,
  options?: SensitiveFsOptions,
): void {
  if (process.platform !== 'win32' || options?.skipWindowsAcl === true) {
    return;
  }

  assertNotSymlinkOrReparseSync(targetPath);

  const stats = fs.lstatSync(targetPath);
  const permissionSpec = stats.isDirectory() ? '(OI)(CI)F' : 'F';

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

function assertPosixUidOwnership(stats: fs.Stats, targetPath: string): void {
  if (typeof process.getuid === 'function') {
    const expectedUid = process.getuid();
    if (stats.uid !== expectedUid) {
      throw new Error(
        `Sensitive path "${targetPath}" is owned by uid ${stats.uid}, expected uid ${expectedUid}`,
      );
    }
  }
}

/**
 * Ensures a directory for sensitive Fish files exists with owner-only permissions:
 * - POSIX: `0700` mode, rejects symlinks, verifies current uid ownership.
 * - Windows: rejects symlinks/reparse points and applies `icacls /inheritance:r /grant:r <user>:(OI)(CI)F`.
 */
export function ensureSensitiveDirSync(dirPath: string, options?: SensitiveFsOptions): void {
  const resolved = path.resolve(dirPath);
  assertPathAncestorsNotSymlinkSync(resolved);

  fs.mkdirSync(resolved, { recursive: true, mode: POSIX_DIR_MODE });

  const stats = fs.lstatSync(resolved);
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`Expected non-symlink directory at sensitive path: ${resolved}`);
  }

  if (isPosixPlatform()) {
    assertPosixUidOwnership(stats, resolved);
    fs.chmodSync(resolved, POSIX_DIR_MODE);
  } else {
    applyWindowsOwnerOnlyAclSync(resolved, options);
  }
}

/**
 * Writes a sensitive file (private keys, bearer tokens, configs) with fail-closed symlink
 * rejection and owner-only permissions (`0600` + `O_NOFOLLOW` on POSIX; `lstatSync` + `icacls` on Windows).
 */
export function writeSensitiveFileSync(
  filePath: string,
  data: string | Uint8Array,
  options?: SensitiveFsOptions,
): void {
  const resolved = path.resolve(filePath);
  const parentDir = path.dirname(resolved);
  ensureSensitiveDirSync(parentDir, options);
  assertNotSymlinkOrReparseSync(resolved);

  const bytes = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data);

  const noFollowFlag =
    isPosixPlatform() && typeof fs.constants.O_NOFOLLOW === 'number'
      ? fs.constants.O_NOFOLLOW
      : 0;
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollowFlag;

  const fd = fs.openSync(resolved, flags, POSIX_FILE_MODE);
  try {
    const stats = fs.fstatSync(fd);
    if (!stats.isFile()) {
      throw new Error(`Sensitive target is not a regular file: ${resolved}`);
    }

    if (isPosixPlatform()) {
      assertPosixUidOwnership(stats, resolved);
      fs.fchmodSync(fd, POSIX_FILE_MODE);
    }

    let offset = 0;
    while (offset < bytes.length) {
      const written = fs.writeSync(fd, bytes, offset, bytes.length - offset);
      if (written <= 0) {
        throw new Error(`Short write while writing sensitive file: ${resolved}`);
      }
      offset += written;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }

  if (!isPosixPlatform()) {
    assertNotSymlinkOrReparseSync(resolved);
    applyWindowsOwnerOnlyAclSync(resolved, options);
  }
}

/**
 * Reads a sensitive file with fail-closed symlink rejection and ownership/permission verification.
 */
export function readSensitiveFileSync(
  filePath: string,
  options?: SensitiveFsOptions,
): Buffer {
  const resolved = path.resolve(filePath);
  assertNotSymlinkOrReparseSync(resolved);

  const noFollowFlag =
    isPosixPlatform() && typeof fs.constants.O_NOFOLLOW === 'number'
      ? fs.constants.O_NOFOLLOW
      : 0;
  const fd = fs.openSync(resolved, fs.constants.O_RDONLY | noFollowFlag);
  try {
    const stats = fs.fstatSync(fd);
    if (!stats.isFile()) {
      throw new Error(`Sensitive target is not a regular file: ${resolved}`);
    }

    if (isPosixPlatform()) {
      assertPosixUidOwnership(stats, resolved);
      if (options?.strictPosixPermissions !== false && (stats.mode & 0o077) !== 0) {
        throw new Error(
          `Sensitive file "${resolved}" has overly permissive mode ${(stats.mode & 0o777).toString(8)}; expected 0600`,
        );
      }
    }

    const buf = Buffer.allocUnsafe(stats.size);
    let offset = 0;
    while (offset < stats.size) {
      const bytesRead = fs.readSync(fd, buf, offset, stats.size - offset, offset);
      if (bytesRead <= 0) {
        break;
      }
      offset += bytesRead;
    }
    return offset === buf.length ? buf : buf.subarray(0, offset);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * UTF-8 convenience wrapper over `readSensitiveFileSync`.
 */
export function readSensitiveTextFileSync(
  filePath: string,
  options?: SensitiveFsOptions,
): string {
  return readSensitiveFileSync(filePath, options).toString('utf8');
}
