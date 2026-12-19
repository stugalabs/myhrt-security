# The iPhone version: what holds, what differs, what is not known

[`ARCHITECTURE.md`](../ARCHITECTURE.md) describes the Android app and promised
that an iPhone release would get its own analysis first. This is it. It covers
MyHRT 1.3.0 for iPhone, the first iPhone version.

Read it as a list of differences. Where this page says nothing, the design is
the one in `ARCHITECTURE.md`: the same encryption module, the same database
layout, the same app lock code, the same export and import.

Each statement below is marked by how we know it:

- **Seen on a phone** means we observed it ourselves on a test iPhone, on
  builds made before release.
- **Read from the build** means we read it out of the built app (its
  `Info.plist`, entitlements or bundle).
- **From Apple's documentation** means we rely on what Apple says iOS does and
  have not been able to observe it ourselves.

There has been no independent third-party audit of either platform.

## 1. The biggest difference: iOS does not block the network

On Android the release build has no INTERNET permission, so the system refuses
the app any network access, whatever its code or its dependencies try. That is
the strongest guarantee MyHRT makes, and **it does not exist on iPhone.** iOS
has no permission of that kind. Any iPhone app may open a connection.

So on iPhone the statement is weaker and of a different kind: **the app's code
opens no network connection.** There is no server, no analytics, no crash
reporting and no advertising code. Nothing in the system enforces that, but you
can watch what the installed app does, as described below.

What supports it:

- **Seen on a phone:** MyHRT did not appear in the iPhone's App Privacy Report
  (Settings > Privacy & Security) while we used the app. That report lists the
  domains each app contacts.
- **Read from the build:** the app has no push-notification entitlement
  (`aps-environment` is removed at build time; every reminder is a local
  notification), no background modes, `NSAllowsArbitraryLoads` is false and
  `NSAllowsLocalNetworking` is absent.
- External links (the privacy policy, a `mailto:`) open in another app.
  No screen uses a web view.

What does not support it, stated plainly:

- The iPhone's Settings page for MyHRT lists a "Mobile Data" switch. iOS lists
  it for many apps, Apple's own Calculator among them. We do not know what
  decides it, and it is no evidence either way.
- React Native's networking code is in the binary on iPhone as it is on
  Android. On Android the missing permission makes it inert. On iPhone only the
  fact that nothing calls it does.
- If you have agreed to share analytics with developers in the iPhone's own
  settings, Apple may collect crash reports from its side. MyHRT adds nothing
  to them and the choice is made in the phone's settings.

**The strongest check you can make yourself** is to run the app behind a proxy
or packet capture and watch for traffic, and to look at App Privacy Report
after some days of use. The App Store's "Data Not Collected" label is our own
declaration to Apple. Apple does not independently verify it.

## 2. Where data is kept

`expo-secure-store` is the iOS Keychain on iPhone. As on Android, most health
data (medications, diary, blood tests, metrics, settings that reveal what you
track) is stored through it, and the high-volume dose history is an SQLite
file holding only AES-256-GCM ciphertext, with its key in the Keychain. The
encryption module is the same file, [`src/aesGcm.ts`](../src/aesGcm.ts), using
the same native OpenSSL library.

**Keychain protection class.** Every entry the app stores its data in is
written as "when unlocked, this device only" (`WHEN_UNLOCKED_THIS_DEVICE_ONLY` in
[`src/secureStorage.ts`](../src/secureStorage.ts)). From Apple's documentation,
that means two things: the entries can be read only while the phone is
unlocked, and they are not included in iCloud Keychain or carried to another
device by a backup. This was set before the first release, so no such entry
exists with a weaker class. The one exception is the widget's own key, which
uses a weaker class on purpose (section 5).

**Files.** The app sets no Data Protection class of its own on its files, so
iOS's default applies (from Apple's documentation: protected until the first
unlock after a restart). The dose database is ciphertext regardless. The
unencrypted files hold interface state only, as on Android.

**Hardware.** From Apple's documentation, Keychain entries are protected by
keys tied to the device's Secure Enclave. We have not measured this and make no
claim beyond Apple's. As on Android, the app has to decrypt your data to show
it, so the key is in memory while the app runs. Nothing here protects against
code running with your privileges on an unlocked, jailbroken phone.

**Face ID** gates the app's screen. It does not bind release of the database
key to a biometric result, the same as on Android.

## 3. Deleting the app does not delete the Keychain

This is the difference most likely to surprise. On Android, uninstalling
removes everything. On iPhone, **iOS keeps an app's Keychain entries after the
app is deleted**, and most of MyHRT's records are Keychain entries.

- **Seen on a phone:** a test build without the clean-up described below
  brought a deleted medication back after the app was deleted and installed
  again.
- What the app does about it: on the first launch after an install, before
  anything is read, it removes whatever an earlier install left in the
  Keychain. It recognises a first launch by markers kept in the app's own
  folder, which iOS does remove with the app. **Seen on a phone:** with the
  clean-up, a reinstall opens empty.

The consequence to be clear about: between deleting the app and opening it
again, the old entries are still in the phone's Keychain. They are readable
only by an app signed by the same developer with the same identifier, on an
unlocked phone, and they are not in backups. If you want the records gone
without reinstalling, use **Settings > Delete all data** in the app before you
delete it. That removes the entries and the database key directly.

## 4. Backups

On Android the app switches the system backup off. iOS has no such switch for
an app, so the app marks its folders to be left out of backups instead, and
relies on the Keychain class above for the Keychain.

- **Seen on a phone:** an encrypted computer backup of the test iPhone (made
  with `idevicebackup2`, read through its `Manifest.db`) contained none of the
  app's records and no copy of the widget's data. What it did contain for
  MyHRT: the app's settings file with one layout flag written by React Native,
  and an empty settings file for the widget's shared group. A backup therefore
  shows that MyHRT is installed.
- **Not seen:** iCloud Backup cannot be inspected. We rely on Apple's
  documentation that it honours the same "exclude from backup" mark.
- **Not done:** the backup was read, never restored to a phone.

## 5. The widget

An iPhone widget is a separate program, written in Swift, that cannot read the
app's storage. So the app prepares a copy of what the widget shows: the doses
of the next seven days (names, amounts, delivery methods, times, and the cycle
day of a cyclical medication), or the "generic to-do list" wording if you chose
that, together with your current streak and which of the past week's days
were complete, which the large widget shows.

- The copy is written to a folder shared between the app and the widget,
  encrypted with AES-256-GCM under a key of the widget's own. **Seen on a
  phone:** the shared file read off the iPhone was ciphertext.
- That key is in the Keychain, shared between the app and the widget, stored
  as "after first unlock, this device only". That is a weaker class than the
  rest of the app uses, on purpose: a widget has to draw on a locked phone.
- A dose ticked on the widget is written as an encrypted note, which the app
  applies the next time it runs.
- The folder is marked to be left out of backups (see section 4).

The limit: **a widget is visible to anyone who can see the screen.** Added to
the Today View, it can be read on a locked phone. The control is the widget
settings in the app (generic to-do list, names only), not encryption.

## 6. Screenshots, recordings and the app switcher

Android refuses the capture when "Block screenshots" is on. iOS offers no such
refusal. On iPhone the app does two things instead:

- it draws its screen in a way that makes screenshots and recordings come out
  black (a technique in the screen-capture library, not an Apple feature), and
- it covers itself with a blank window whenever it is not in front, and while
  the screen is being recorded or mirrored.

**Seen on a phone:** a screen recording came out black, the app-switcher card
was blank with a pop-up open, and the cover came up during a recording.

This is a deterrent, and a weaker one than Android's. A future iOS version
could stop honouring the technique, and nothing stops another camera.

## 7. Smaller differences

- **Recovery code on the clipboard.** Copied to this phone's pasteboard only
  (not passed to your other Apple devices) and set to expire after five
  minutes. **Seen on a phone:** a paste inside five minutes worked, one after
  did not. Another app can still read it while it is there.
- **Export.** The file leaves through the iOS share sheet, with "Copy"
  removed so a whole export is not put on the pasteboard. If you save it to a
  folder under iCloud Drive, iOS uploads it to iCloud. As on Android, an
  exported file is outside the app's control.
- **Neutral icon.** iOS lets an app change its icon but not its name. The
  name under the icon stays MyHRT, iOS announces each change, and the name
  still appears in Settings, Search, Siri Suggestions, Screen Time and the App
  Store.
- **Reminders** are local notifications. Nothing is registered with Apple's
  push service.
- **No background task.** The Android app re-queues reminders in the
  background. On iPhone the app runs no background task; reminders are topped
  up when you open it.

## 8. The published source and this build

The files in `src/` are copied from the app. The iPhone 1.3.0 build was made
from a slightly earlier state of the code than Android 1.3.1, which is what
`src/` tracks. Of the mirrored files, one differs: `doseLogTypes.ts` gained an
optional `loggedAt` field in Android 1.3.1 that the iPhone 1.3.0 build does
not have. The rest are identical.

**Not published here yet:** the iPhone-only code. That is the Swift widget, the
first-launch Keychain clean-up, the widget's encryption helper, the
backup-exclusion module and the cover window. Sections 3 to 6 describe what
that code does, and you cannot yet read it. Adding it is on the roadmap.

## 9. What we do not know

- Whether iCloud Backup leaves the records out (section 4).
- What a restore of a backup to another phone produces (section 4).
- What the widget draws after a restart, before the phone is first unlocked.
- What makes iOS list a "Mobile Data" switch for the app (section 1).
- Whether the App Store binary matches this source. There is no reproducible
  build on either platform.
- Behaviour on iPad, Mac and Vision Pro. The app is not offered for them.
- Behaviour on other iPhones. The checks were made on one test phone with a
  current iOS; iOS 16.4 and 17.5 were run in the Simulator only.

If something here is stronger than what you observe, that is a bug in this
page. Tell us: **privacy@myhrt.health**, or the form at
[myhrt.health/contact](https://myhrt.health/contact/).
