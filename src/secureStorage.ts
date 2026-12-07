// Native (Android / iOS): uses Android Keystore / iOS Keychain via expo-secure-store.
//
// expo-secure-store itself enforces a 2048-byte (UTF-8) limit per value on BOTH
// platforms, see byteCountOverLimit() in its source. Above that it logs a
// warning today and is documented to throw in a future SDK version. This is a
// constraint of the JS wrapper, not of the native storage backend, so it applies
// uniformly on Android and iOS regardless of either platform's real capacity.
// Large values are split into chunks, sized in actual UTF-8 bytes (not JS
// string length) so multi-byte content (non-ASCII diary notes, emoji) can't
// silently produce an oversized chunk, with a `key__n` record that says where
// they are.
//
// TWO LAYOUTS, both read (never drop the first: existing installs hold it):
//   - before 2026-12-06: `key__n` = "N", chunks at `key__0` .. `key__N-1`;
//   - since: `key__n` = "g<gen>:N", chunks at `key__g<gen>__0` .. `__N-1`.
//
// WRITE ORDER. A value is replaced without a moment at which neither the old
// nor the new one can be read: the new chunks are written under a generation
// number the old value does not use, then the one small `key__n` record is
// switched to that generation (a single write: the commit), and only then are
// the old chunks removed. Stopped at any point, a later read gets the old value
// whole or the new value whole. Until 2026-12-06 the old chunks were deleted
// FIRST, so an app killed or a Keystore error in the middle of a write left
// nothing: a whole stored list (medications, blood tests) read as empty or threw
// (two outside audits, 2026-12-05 and 2026-12-06).
//
// Reads transparently reassemble chunks. Unchunked values still read normally.
import * as SecureStore from "expo-secure-store";

// Safety margin under expo-secure-store's 2048-byte limit.
const MAX_CHUNK_BYTES = 1900;
const CHUNK_META = "__n";

// iOS only (Android ignores the option): every entry is written "this device only",
// so the Keychain never puts it into a backup in a form another device can read, an
// encrypted backup made to a computer included. The entry stays readable only while
// the phone is unlocked, which is also the library's default. Moving records to
// another phone goes through the app's own export and import.
const WRITE_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

function utf8ByteLength(str: string): number {
  return new TextEncoder().encode(str).length;
}

/** Splits `val` into chunks each <= maxBytes when UTF-8 encoded, without splitting surrogate pairs. */
function chunkByUtf8Bytes(val: string, maxBytes: number): string[] {
  const chunks: string[] = [];
  let i = 0;
  while (i < val.length) {
    let end = Math.min(i + maxBytes, val.length);
    while (end > i && utf8ByteLength(val.slice(i, end)) > maxBytes) end--;
    if (end < val.length && end > i) {
      const code = val.charCodeAt(end - 1);
      if (code >= 0xd800 && code <= 0xdbff) end--; // keep surrogate pairs intact
    }
    if (end <= i) end = i + 1; // always advance at least one char
    chunks.push(val.slice(i, end));
    i = end;
  }
  return chunks;
}

// Caps how many native SecureStore calls are ever in flight at once for a single
// chunked read/write/delete. Firing hundreds of simultaneous native bridge calls
// (e.g. for a very large chunked value) can overwhelm the bridge/native module
// and present as the app freezing, even though each individual call is fast.
const MAX_CONCURRENT_CHUNK_OPS = 8;

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const i = cursor++;
      results[i] = await fn(items[i], i);
    }
  }
  const workerCount = Math.min(limit, items.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

/** Where a chunked value's pieces are: the parsed `key__n` record. */
type ChunkMeta = { gen: number | null; count: number };

/** Reads a `key__n` record in either layout; null for anything else. */
function parseMeta(meta: string | null): ChunkMeta | null {
  if (!meta) return null;
  const tagged = /^g([0-9]+):([0-9]+)$/.exec(meta);
  if (tagged) {
    const count = parseInt(tagged[2], 10);
    return count > 0 ? { gen: parseInt(tagged[1], 10), count } : null;
  }
  if (!/^[0-9]+$/.test(meta)) return null;
  const count = parseInt(meta, 10);
  return count > 0 ? { gen: null, count } : null;
}

function chunkKey(key: string, gen: number | null, i: number): string {
  return gen === null ? `${key}__${i}` : `${key}__g${gen}__${i}`;
}

function deleteChunks(key: string, meta: ChunkMeta): Promise<void[]> {
  return mapWithConcurrency(
    Array.from({ length: meta.count }, (_, i) => i),
    MAX_CONCURRENT_CHUNK_OPS,
    (i) => SecureStore.deleteItemAsync(chunkKey(key, meta.gen, i))
  );
}

async function getItem(key: string): Promise<string | null> {
  const meta = parseMeta(await SecureStore.getItemAsync(key + CHUNK_META));
  if (meta) {
    const parts = await mapWithConcurrency(
      Array.from({ length: meta.count }, (_, i) => i),
      MAX_CONCURRENT_CHUNK_OPS,
      (i) => SecureStore.getItemAsync(chunkKey(key, meta.gen, i))
    );
    if (parts.some((p) => p == null)) {
      // A chunk read came back null (Keystore fault, damaged store). Joining the
      // pieces would be silently truncated JSON, which safeJsonParse then turns into
      // an empty fallback that a save path can persist over real data (feeds M-4).
      // Fail loudly so the caller can't treat a truncated value as real.
      throw new Error(`secureStorage: value for "${key}" is missing a chunk (expected ${meta.count}); refusing to return a truncated value`);
    }
    return parts.join("");
  }
  return SecureStore.getItemAsync(key);
}

async function setItem(key: string, val: string): Promise<void> {
  const prev = parseMeta(await SecureStore.getItemAsync(key + CHUNK_META));

  if (utf8ByteLength(val) <= MAX_CHUNK_BYTES) {
    // The plain entry is written first. While the old `key__n` record exists a
    // read still returns the old chunked value; removing that record is the
    // commit, and the old chunks go last.
    await SecureStore.setItemAsync(key, val, WRITE_OPTIONS);
    if (prev) {
      await SecureStore.deleteItemAsync(key + CHUNK_META);
      // The value is saved once that record is gone. Removing the old chunks is
      // tidying: a failure there must not be reported as a failed save.
      try { await deleteChunks(key, prev); } catch { /* left behind, never read */ }
    }
    return;
  }

  // A generation the value in place does not use. Chunks a stopped earlier
  // attempt left under this number are simply written over.
  const gen = prev && prev.gen !== null ? prev.gen + 1 : 1;
  const chunks = chunkByUtf8Bytes(val, MAX_CHUNK_BYTES);
  // Chunks are independent writes, bounded concurrency avoids flooding the native
  // bridge with potentially hundreds of simultaneous calls for a very large value.
  await mapWithConcurrency(
    chunks,
    MAX_CONCURRENT_CHUNK_OPS,
    (chunk, i) => SecureStore.setItemAsync(chunkKey(key, gen, i), chunk, WRITE_OPTIONS)
  );
  // The commit: one write, after every chunk has landed.
  await SecureStore.setItemAsync(key + CHUNK_META, `g${gen}:${chunks.length}`, WRITE_OPTIONS);

  // From here the new value is the one that is read. What follows is tidying:
  // the old value's chunks, a plain entry from when the value was small, and any
  // chunk past the end that a stopped earlier attempt left under this generation.
  // A failure in it must not be reported as a failed save: the value is saved.
  try {
    if (prev) await deleteChunks(key, prev);
    await SecureStore.deleteItemAsync(key);
    for (let i = chunks.length; (await SecureStore.getItemAsync(chunkKey(key, gen, i))) != null; i++) {
      await SecureStore.deleteItemAsync(chunkKey(key, gen, i));
    }
  } catch { /* left behind, never read */ }
}

async function removeItem(key: string): Promise<void> {
  const meta = parseMeta(await SecureStore.getItemAsync(key + CHUNK_META));
  // The record first: without it a read can no longer reach half-removed chunks.
  await SecureStore.deleteItemAsync(key + CHUNK_META);
  if (meta) await deleteChunks(key, meta);
  await SecureStore.deleteItemAsync(key);
}

// ==================== GLOBAL SERIALIZATION ====================
// All SecureStore operations run strictly one-at-a-time through this queue.
// Rationale: on a Samsung A41 (Android 11), concurrent SecureStore reads,
// e.g. Home's first load racing the startup backup snapshot's ~17 reads after
// the splash screen stopped serializing them, intermittently NEVER RESOLVED
// (Keystore-level hang; JS thread confirmed idle via a heartbeat probe while
// loadData sat awaiting a read forever, 2026-07-07). Samsung keymaster HALs
// are known to misbehave under concurrent operations. Individual ops are
// single-digit milliseconds, so serializing costs nothing measurable, and the
// per-op chunk fan-out (mapWithConcurrency above) still parallelises WITHIN
// one logical operation, the queue wraps whole getItem/setItem/removeItem
// calls, not individual chunk reads.
//
// A failed op must not wedge the queue: the chain continues via .then(fn, fn).
let _queue: Promise<unknown> = Promise.resolve();
function _serialize<T>(fn: () => Promise<T>): Promise<T> {
  const next = _queue.then(fn, fn);
  _queue = next.catch(() => undefined);
  return next;
}

export default {
  getItem: (key: string) => _serialize(() => getItem(key)),
  setItem: (key: string, val: string) => _serialize(() => setItem(key, val)),
  removeItem: (key: string) => _serialize(() => removeItem(key)),
  clear: async () => {},
};
