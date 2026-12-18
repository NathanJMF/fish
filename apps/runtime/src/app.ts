import {
  BrowserWindow,
  app,
  clipboard,
  session as electronSessionModule,
} from 'electron';
import {
  assertSafeProcessArgv,
  createFishRuntime,
  loadFishConfig,
  type FishRuntimeController,
  type HeadlessBrowserWindowLike,
  type HeadlessWindowFactory,
  type HeadlessWindowOptions,
  type LoadedFishConfig,
  type SessionFactory,
  type SessionLike,
} from './index.js';

// ============================================================================
// 1. Pre-ready Startup Security Guards (MUST execute BEFORE app.whenReady())
// ============================================================================

let fishConfig: LoadedFishConfig;
try {
  assertSafeProcessArgv(process.argv);
  fishConfig = loadFishConfig();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[fish:security] ${message}\n`);
  process.exit(1);
}

if (process.platform === 'linux') {
  // Prevent 25s D-Bus org.freedesktop.secrets hang under EnableCookieEncryption fuse.
  app.commandLine.appendSwitch('password-store', 'basic');
}

if (process.platform === 'win32') {
  app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');
}

const gotSingleInstanceLock = app.requestSingleInstanceLock();
if (!gotSingleInstanceLock) {
  app.quit();
  process.exit(0);
}

// CRITICAL: Explicit NO-OP prevents Electron's built-in lib/browser/init.ts from
// auto-quitting the headless daemon when zero BrowserWindows are open!
app.on('window-all-closed', () => {});

// ============================================================================
// 2. Wave 0B-Locked Candidate B Headless Offscreen Window Factory
// ============================================================================

const electronSessionFactory: SessionFactory = {
  fromPartition(partition: string, opts?: { cache?: boolean }): SessionLike {
    const resolvedOpts = opts && opts.cache !== undefined ? { cache: opts.cache } : undefined;
    return electronSessionModule.fromPartition(partition, resolvedOpts) as unknown as SessionLike;
  },
};

const createCandidateBHeadlessWindow: HeadlessWindowFactory = (
  options: HeadlessWindowOptions,
): HeadlessBrowserWindowLike => {
  const win = new BrowserWindow({
    show: false,
    width: options.width,
    height: options.height,
    useContentSize: true,
    webPreferences: {
      offscreen: true,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      devTools: false,
      backgroundThrottling: false,
      session: options.webPreferences.session as unknown as Electron.Session,
    },
  });

  // Initialize idle: stop offscreen painting and drop rAF to 1 Hz until a viewer subscribes.
  win.webContents.stopPainting();
  win.webContents.setFrameRate(1);

  return win as unknown as HeadlessBrowserWindowLike;
};

// ============================================================================
// 3. Daemon Lifecycle & Clean SIGINT / SIGTERM Shutdown + RAM Zeroization
// ============================================================================

let runtime: FishRuntimeController | null = null;
let shuttingDown = false;

async function shutdownGracefully(exitCode: number): Promise<void> {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  try {
    if (runtime) {
      await runtime.stop();
      runtime = null;
    }
  } catch (err) {
    process.stderr.write(
      `[fish:shutdown] Error during teardown: ${err instanceof Error ? err.message : String(err)}\n`,
    );
  }

  app.exit(exitCode);
}

process.on('SIGINT', () => {
  void shutdownGracefully(0);
});

process.on('SIGTERM', () => {
  void shutdownGracefully(0);
});

app.on('before-quit', (event) => {
  if (!shuttingDown && runtime) {
    event.preventDefault();
    void shutdownGracefully(0);
  }
});

async function startDaemon(): Promise<void> {
  runtime = createFishRuntime({
    config: fishConfig,
    sessionFactory: electronSessionFactory,
    createHeadlessWindow: createCandidateBHeadlessWindow,
    onClearClipboardIfTainted: () => {
      try {
        clipboard.clear();
      } catch {
        // Best-effort clipboard clear on headless environments.
      }
    },
  });

  const started = await runtime.start();
  process.stderr.write(
    `[fish] Headless runtime ready (nodeId=${fishConfig.nodeId}, agent=${started.agentAddress.url}, owner=${started.ownerAddress.url}, certSha256=${started.certSha256})\n`,
  );

  // Best-effort non-blocking Keeper auto-pair with automatic backoff retries while unpaired.
  runtime.startKeeperAutoPairLoop({
    onPaired: () => {
      process.stderr.write(
        `[fish:keeper] Auto-paired consumer "${fishConfig.keeperConsumerId}" in RAM\n`,
      );
    },
  });
}

void app.whenReady().then(() =>
  startDaemon().catch((err) => {
    process.stderr.write(
      `[fish] Fatal startup error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`,
    );
    void shutdownGracefully(1);
  }),
);
