import { useStorage } from "nitropack/runtime";
export const REFRESH_LOCK_TTL_MS = 1e4;
export const REFRESH_LOCK_WAIT_MS = 12e3;
export const REFRESH_REQUEST_TIMEOUT_MS = 8e3;
export const SESSION_FETCH_REFRESH_WAIT_MS = 3e3;
export const REFRESH_LOCK_POLL_MS = 100;
const STORAGE_BASE = "oidc";
const LOCK_KEY_SEGMENT = "refresh-lock";
const RELEASE_SCRIPT = 'if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end';
const DEFAULT_TIMING = {
  ttlMs: REFRESH_LOCK_TTL_MS,
  waitMs: REFRESH_LOCK_WAIT_MS,
  pollMs: REFRESH_LOCK_POLL_MS
};
export class RefreshLockTimeoutError extends Error {
  constructor(waitMs) {
    super(`Timed out after ${waitMs} ms waiting for a concurrent token refresh`);
    this.name = "RefreshLockTimeoutError";
  }
}
export function resolveRedisLock(sessionId) {
  const root = useStorage();
  if (typeof root.getMount !== "function") return void 0;
  const driver = root.getMount(STORAGE_BASE)?.driver;
  if (driver?.name !== "redis" || typeof driver.getInstance !== "function") return void 0;
  const client = driver.getInstance();
  const base = (driver.options?.base || "").replace(/:$/, "");
  const key = [base, LOCK_KEY_SEGMENT, sessionId].filter(Boolean).join(":");
  return { key, client };
}
export function sameRefreshToken(a, b) {
  return a.refreshToken?.encryptedToken === b.refreshToken?.encryptedToken && a.refreshToken?.iv === b.refreshToken?.iv;
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export async function coordinateRefresh(sessionId, seen, onReleaseError, timing = DEFAULT_TIMING) {
  const lock = resolveRedisLock(sessionId);
  if (!lock) return { kind: "unlocked" };
  const token = globalThis.crypto.randomUUID();
  const release = async () => {
    try {
      await lock.client.eval(RELEASE_SCRIPT, 1, lock.key, token);
    } catch (error) {
      onReleaseError(error);
    }
  };
  const storage = useStorage(STORAGE_BASE);
  const deadline = Date.now() + timing.waitMs;
  for (; ; ) {
    const acquired = await lock.client.set(lock.key, token, "PX", timing.ttlMs, "NX") === "OK";
    const current = await storage.getItem(
      sessionId
    );
    if (!current?.refreshToken) {
      if (acquired) await release();
      return { kind: "gone" };
    }
    if (!sameRefreshToken(seen, current)) {
      if (acquired) await release();
      return { kind: "refreshed", persistentSession: current };
    }
    if (acquired) return { kind: "locked", persistentSession: current, release };
    if (Date.now() >= deadline) throw new RefreshLockTimeoutError(timing.waitMs);
    await sleep(timing.pollMs);
  }
}
