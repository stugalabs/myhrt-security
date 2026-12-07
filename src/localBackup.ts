// Automatic local backup of all health data, a last-resort safety net in case
// a future bug (anywhere in the app) causes data loss, independent of any
// specific storage layer. Runs at most once per calendar day, fire-and-forget,
// and must never throw or block app startup. Restore is a separate, explicit,
// user-confirmed action, never triggered automatically.
//
// Snapshot reuses loadAllUserData() (also used by the manual JSON export) so
// it stays in sync with whatever data domains the app tracks, rather than
// duplicating a second "everything" list that could drift out of date.
//
// Encrypted with the same device-bound AES-256-GCM key already used for
// dose_logs (utils/doseLogsDb.ts), no user password, since this backup is
// automatic and silent. The key never leaves SecureStore (Android Keystore /
// iOS Keychain); only ciphertext touches disk, in the app's private document
// directory. android:allowBackup="false" already excludes the whole app from
// Android's OS-level cloud backup, so this file never leaves the device.
import * as FileSystem from "expo-file-system/legacy";
import AsyncStorage from "@react-native-async-storage/async-storage";
// Metro resolves aesGcm.ts (react-native-quick-crypto, hardware AES) on native
// and aesGcm.web.ts (@noble pure-JS) on web, same wire format either way, and
// the same format previously produced inline here, so old backups stay readable.
import { encryptGcm, decryptGcm } from "./aesGcm";
import { getDoseLogsEncryptionKey, dbRestoreAllDoseLogs } from "./doseLogsDb";
import { loadAllUserData } from "../services/export/exportJson";
import type { DomainData } from "../services/export/exportTypes";
import { TRANSFERABLE_PREFERENCE_KEYS } from "../services/export/transferablePreferences";
import {
  saveMedications,
  saveSymptomLogs,
  saveBloodTestLogs,
  saveBleedingLogs,
  saveReminderSettings,
  getReminderSettings,
  saveUnitPreferences,
  saveCustomTrackingItems,
  saveCustomBloodMarkers,
  saveInjectionSitePreferences,
  saveUserProfile,
  setHRTType,
  setBleedingColor,
  setCalendarStyle,
  setAdherenceChartStyle,
  storageSet,
  storageGet,
  storageRemove,
} from "./storage";

const LAST_BACKUP_DATE_KEY = "last_local_backup_date";
const BACKUP_ENABLED_KEY = "local_backup_enabled";
const BACKUP_DIR = (FileSystem.documentDirectory ?? "") + "local_backups/";
const MAX_BACKUPS = 3;
const BACKUP_FORMAT_VERSION = 1;

// ==================== ENABLE/DISABLE PREFERENCE ====================
// Opt-in: disabled by default. The user turns this on explicitly in Settings,
// which keeps it coherent with the manual cloud backup (also an explicit
// choice) and avoids putting extra copies of health data on disk without the
// user asking for them. Plain AsyncStorage, this is a UI preference, not
// sensitive health data itself.

/** Defaults to false (disabled): local backups are opt-in, turned on explicitly in Settings. */
export async function isLocalBackupEnabled(): Promise<boolean> {
  try {
    const raw = await AsyncStorage.getItem(BACKUP_ENABLED_KEY);
    return raw === "true";
  } catch {
    return false;
  }
}

export async function setLocalBackupEnabled(enabled: boolean): Promise<void> {
  await AsyncStorage.setItem(BACKUP_ENABLED_KEY, enabled ? "true" : "false");
}

// One-time offer to turn backups on, surfaced on Home once the user has data
// worth protecting (see app/(tabs)/home.tsx). "Seen" is stored whether they
// accept or decline, so the offer never shows twice. On read error, treat as
// seen, better to skip the offer than to nag on every launch.
const BACKUP_OFFER_SEEN_KEY = "local_backup_offer_seen";

export async function hasSeenBackupOffer(): Promise<boolean> {
  try {
    return (await AsyncStorage.getItem(BACKUP_OFFER_SEEN_KEY)) === "true";
  } catch {
    return true;
  }
}

export async function markBackupOfferSeen(): Promise<void> {
  try { await AsyncStorage.setItem(BACKUP_OFFER_SEEN_KEY, "true"); } catch {}
}

// ==================== ENCRYPTION (shared with doseLogsDb.ts) ====================
// Delegated to utils/aesGcm, same key, same wire format as before.

const _encrypt = encryptGcm;
const _decrypt = decryptGcm;

// ==================== BACKUP ====================

export type LocalBackupInfo = {
  filename: string;
  createdAt: string; // ISO timestamp, parsed from the filename
};

async function _ensureBackupDir(): Promise<void> {
  const info = await FileSystem.getInfoAsync(BACKUP_DIR);
  if (!info.exists) {
    await FileSystem.makeDirectoryAsync(BACKUP_DIR, { intermediates: true });
  }
}

/**
 * Lists existing local backups, newest first. Safe to call any time (e.g. to
 * show "Last backup: ..." in Settings).
 */
export async function listLocalBackups(): Promise<LocalBackupInfo[]> {
  try {
    const info = await FileSystem.getInfoAsync(BACKUP_DIR);
    if (!info.exists) return [];
    const files = await FileSystem.readDirectoryAsync(BACKUP_DIR);
    return files
      .filter((f) => f.startsWith("backup_") && f.endsWith(".enc"))
      .map((f) => ({ filename: f, createdAt: f.slice("backup_".length, -".enc".length) }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  } catch {
    return [];
  }
}

/**
 * Deletes every local backup file. Must be called alongside "Clear all data"
 * (utils/storage.ts's clearAllData(), which this file deliberately does not
 * import, it already imports several save* functions FROM storage.ts, so the
 * reverse import would be a require cycle, same reasoning as the reminder-
 * cancellation comment in settings.tsx's doClearData). clearAllData() deletes
 * dose_logs_db_key, the same key backups are encrypted with, any backup made
 * before that point becomes permanently undecryptable garbage the moment the
 * key is gone, so leaving the files behind serves no purpose and just shows
 * the user backups that will always fail to restore. Safe to call even if no
 * backups exist yet.
 */
export async function deleteAllLocalBackups(): Promise<void> {
  try {
    await FileSystem.deleteAsync(BACKUP_DIR, { idempotent: true });
  } catch (e) {
    if (__DEV__) console.warn("Failed to delete local backups (non-fatal):", e);
  }
}

/**
 * Runs the daily backup if one hasn't already run today. Fire-and-forget from
 * _layout.tsx, must never throw and must never block startup.
 */
export async function runDailyLocalBackupIfNeeded(): Promise<void> {
  try {
    if (!(await isLocalBackupEnabled())) return;
    // The phone's own day, in the YYYY-MM-DD form the gate has always stored.
    // It was the UTC day: the "day" then turned over in the middle of the
    // user's day away from UTC. The first run after this change may see a
    // stored value one day off and make one extra backup, which rotation absorbs.
    const now = new Date();
    const todayStr = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
    const lastRun = await AsyncStorage.getItem(LAST_BACKUP_DATE_KEY);
    if (lastRun === todayStr) return;

    const data = await loadAllUserData();

    // Skip if there's nothing worth backing up yet (fresh install, no medications added).
    if (!data.medications || data.medications.length === 0) return;

    const snapshot = JSON.stringify({ formatVersion: BACKUP_FORMAT_VERSION, createdAt: new Date().toISOString(), data });

    await _ensureBackupDir();
    const key = await getDoseLogsEncryptionKey();
    const encrypted = _encrypt(key, snapshot);
    const filename = `backup_${new Date().toISOString().replace(/[:.]/g, "-")}.enc`;
    await FileSystem.writeAsStringAsync(BACKUP_DIR + filename, encrypted, { encoding: FileSystem.EncodingType.UTF8 });

    // Rotate: keep only the MAX_BACKUPS most recent files.
    const existing = await listLocalBackups();
    const toDelete = existing.slice(MAX_BACKUPS);
    await Promise.all(toDelete.map((b) => FileSystem.deleteAsync(BACKUP_DIR + b.filename, { idempotent: true })));

    await AsyncStorage.setItem(LAST_BACKUP_DATE_KEY, todayStr);
  } catch (e) {
    if (__DEV__) console.warn("Local backup failed (non-fatal):", e);
  }
}

// ==================== RESTORE ====================

async function _loadBackupFile(filename: string): Promise<{ formatVersion: number; createdAt: string; data: DomainData }> {
  const key = await getDoseLogsEncryptionKey();
  const raw = await FileSystem.readAsStringAsync(BACKUP_DIR + filename, { encoding: FileSystem.EncodingType.UTF8 });
  const decrypted = _decrypt(key, raw);
  return JSON.parse(decrypted) as { formatVersion: number; createdAt: string; data: DomainData };
}

// Same five categories/labels as EXPORT_CATEGORIES in components/ExportOptionsModal.tsx,
// keep both in sync if a new data domain is ever added to either.
export type BackupCategoryCounts = {
  medications: number;
  doseHistory: number;
  diary: number;
  bloodTests: number;
  bodyMetrics: number;
  bleeding: number;
};

/**
 * Decrypts a backup just far enough to report what's in it, without restoring
 * anything, used to show category counts in the restore confirmation dialog
 * before the user commits to an irreversible overwrite.
 */
export async function peekLocalBackup(filename: string): Promise<{ createdAt: string; counts: BackupCategoryCounts }> {
  const parsed = await _loadBackupFile(filename);
  const data = parsed.data;
  return {
    createdAt: parsed.createdAt,
    counts: {
      medications: data.medications.length,
      doseHistory: data.doseLogs.length,
      diary: data.diaryLogs.length,
      bloodTests: data.bloodTests.length,
      bodyMetrics: data.weightLogs.length + data.measurements.length,
      bleeding: (data.bleeding ?? []).length,
    },
  };
}

// reminder_settings also holds the switches that keep medication names off the
// home-screen widget and out of notifications. A snapshot replaces the reminders,
// but it must not switch that protection OFF on this phone: a file from a phone
// that never opened those settings carries none, and the widget would be redrawn
// with real names (audit, 2026-11-22). A switch that is on in either place stays
// on; where this phone's to-do look is on, its own label and title stay with it.
const PRIVACY_SWITCHES = [
  "notificationPrivacy",
  "bloodTestNotificationPrivacy",
  "widgetPrivacy",
  "widgetHideMethod",
  "widgetHideProgress",
  "widgetNamesOnly",
  // The other two switches that keep something off the widget (Settings >
  // Widgets): the upcoming doses and the title. A restore used to switch both
  // back off (audit, 2026-12-05).
  "widgetHideUpcoming",
  "widgetHideTitle",
] as const;

export function keepPrivacySwitches<T extends object>(incoming: T, current: Record<string, unknown> | null | undefined): T {
  if (!current) return incoming;
  const out: Record<string, unknown> = { ...(incoming as Record<string, unknown>) };
  for (const key of PRIVACY_SWITCHES) {
    if (current[key] === true) out[key] = true;
  }
  if (current.widgetPrivacy === true || current.widgetHideMethod === true || current.widgetHideProgress === true) {
    if (typeof current.widgetPrivacyLabel === "string") out.widgetPrivacyLabel = current.widgetPrivacyLabel;
    if (typeof current.widgetTitle === "string") out.widgetTitle = current.widgetTitle;
  }
  return out as T;
}

// The two content switches that stay on when they are on in this phone,
// whatever the snapshot says: someone who chose not to be shown the
// anatomy-specific sections should not have an import bring them back.
const KEPT_WHEN_ON = ["hide_anatomy_sensitive", "anatomy_pref_card_hidden"] as const;

/**
 * Decides what a restore does with each set-up preference. A snapshot that
 * carries a preferences block replaces the phone's: a key it holds is written,
 * and a key it leaves out is removed, so that preference reads as its default
 * again. Until 2026-12-03 a key the snapshot left out kept the phone's value,
 * so an accent picked after a "Delete all data" survived an import of a file
 * from a phone on the default colour. A snapshot with no block at all (written
 * before 1.3.0) changes nothing.
 */
export function planPreferenceRestore(
  prefs: Record<string, string> | undefined,
  current: Record<string, string | null | undefined>,
): { set: [string, string][]; remove: string[] } {
  const set: [string, string][] = [];
  const remove: string[] = [];
  if (!prefs) return { set, remove };
  for (const key of TRANSFERABLE_PREFERENCE_KEYS) {
    if ((KEPT_WHEN_ON as readonly string[]).includes(key) && current[key] === "true") continue;
    const value = prefs[key];
    if (typeof value === "string") set.push([key, value]);
    else remove.push(key);
  }
  return { set, remove };
}

/**
 * Writes a full data snapshot into the app, overwriting whatever is currently
 * stored. Shared by the local-backup restore below and by the file import
 * (app/import-data.tsx, via services/import). Destructive: callers confirm
 * with the user first. Reminders and widgets are the caller's to refresh
 * afterwards; this file stays free of those modules.
 *
 * Dose logs go through dbRestoreAllDoseLogs(): the whole table replaced in one
 * transaction, so a failed insert (a duplicate id in a hand-edited file) leaves
 * the previous history in place instead of an empty table (audit, 2026-11-22).
 * It bypasses the SQLite "replace all" path's circuit breaker (see
 * doseLogsDb.ts), which is designed to refuse exactly this kind of
 * full-history overwrite when it isn't clearly intentional; here it is.
 *
 * Order (since 2026-12-06): the dose rows are checked first, before anything is
 * written; then every other record is written; the dose history is replaced
 * LAST. The other records are about 45 separate writes to secure storage and
 * cannot be made one step with the database, so a failure among them can still
 * leave a mix of old and new there. What the order gives: a snapshot whose dose
 * rows would be refused changes nothing at all, and a failure among the other
 * writes leaves the previous dose history in place. Before, the history was
 * replaced first, so that same failure left the new history beside old
 * medications. The dose history is either fully the snapshot's or unchanged in
 * every case, which is what the two failure messages say.
 */
export async function applyRestoredData(data: DomainData): Promise<{ doseLogCount: number }> {
  // The one known way the last step fails is a row the table cannot take: no
  // id, or an id used twice. Found here, nothing has been written yet.
  const seenIds = new Set<string>();
  for (const log of data.doseLogs) {
    if (!log || typeof log.id !== "string" || log.id === "" || seenIds.has(log.id)) {
      throw new Error("The snapshot's dose history has a row with a missing or repeated id.");
    }
    seenIds.add(log.id);
  }

  // Cosmetic view preferences. Guarded and validated because an older backup
  // predates this field (undefined at runtime), same pattern as data.bleeding.
  const dp = data.displayPreferences;

  // Set-up preferences (orderings, hidden items, units...), stored as the raw
  // strings they were read as. Only keys on the transferable list are touched,
  // whatever the snapshot carries; see planPreferenceRestore for the rule.
  const keptNow: Record<string, string | null> = {};
  for (const key of KEPT_WHEN_ON) {
    // A failed read is treated as "not on".
    try { keptNow[key] = await storageGet(key); } catch { keptNow[key] = null; }
  }
  const prefPlan = planPreferenceRestore(data.preferences, keptNow);
  const prefWrites = [
    ...prefPlan.set.map(([key, value]) => storageSet(key, value)),
    ...prefPlan.remove.map((key) => storageRemove(key)),
  ];

  // Read before anything is written. A failed read is treated as "nothing to keep".
  let current: Record<string, unknown> | null = null;
  try { current = (await getReminderSettings()) as Record<string, unknown> | null; } catch {}
  const reminderSettings = keepPrivacySwitches(data.reminderSettings ?? {}, current);

  await Promise.all([
    ...prefWrites,
    saveMedications(data.medications),
    saveSymptomLogs(data.diaryLogs),
    saveBloodTestLogs(data.bloodTests),
    saveBleedingLogs(data.bleeding ?? []),
    // A snapshot with no reminders clears the phone's: left in place, they pointed at
    // medication ids that no longer existed after the import (audit, 2026-11-22).
    // This phone's privacy switches are kept (see keepPrivacySwitches).
    saveReminderSettings(reminderSettings),
    data.unitPreferences ? saveUnitPreferences(data.unitPreferences) : Promise.resolve(),
    saveCustomTrackingItems(data.customTrackingItems),
    saveCustomBloodMarkers(data.customBloodMarkers),
    data.injectionSitePreferences ? saveInjectionSitePreferences(data.injectionSitePreferences) : Promise.resolve(),
    data.profile ? saveUserProfile(data.profile) : Promise.resolve(),
    data.hrtType ? setHRTType(data.hrtType) : Promise.resolve(),
    storageSet("medication_change_log", JSON.stringify(data.medicationChanges)),
    storageSet("weight_logs", JSON.stringify(data.weightLogs)),
    storageSet("measurement_logs", JSON.stringify(data.measurements)),
    storageSet("added_blood_markers", JSON.stringify(data.addedBloodMarkers)),
    storageSet("measurement_custom_fields", JSON.stringify(data.measurementCustomFields)),
    storageSet("blood_test_reference_ranges", JSON.stringify(data.bloodTestReferenceRanges)),
    dp?.bleedingColor === "rose" || dp?.bleedingColor === "blue" || dp?.bleedingColor === "purple"
      ? setBleedingColor(dp.bleedingColor) : Promise.resolve(),
    dp?.calendarStyle === "dots" || dp?.calendarStyle === "solid" || dp?.calendarStyle === "rings"
      ? setCalendarStyle(dp.calendarStyle) : Promise.resolve(),
    dp?.adherenceChartStyle === "dots" || dp?.adherenceChartStyle === "line"
      ? setAdherenceChartStyle(dp.adherenceChartStyle) : Promise.resolve(),
  ]);

  // Last, and in one transaction: see the note on the order above.
  await dbRestoreAllDoseLogs(data.doseLogs);

  return { doseLogCount: data.doseLogs.length };
}

/**
 * Restores all health data from a local backup file. Destructive and must only
 * be called after explicit user confirmation (the Settings screen shows a
 * two-step dialog with the snapshot's contents first).
 */
export async function restoreFromLocalBackup(filename: string): Promise<{ doseLogCount: number }> {
  const parsed = await _loadBackupFile(filename);
  return applyRestoredData(parsed.data);
}
