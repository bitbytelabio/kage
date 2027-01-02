# Refreshing browser profiles

kage embeds a TLS + HTTP/2 + QUIC + HTTP/3 profile per browser, major and OS
(`crates/kage-engine/profiles/<browser>-<major>-<os>.json`; `crates/kage-engine/build.rs` embeds
every file there). Policy: keep every captured major; the newest is the default
(`<browser>-<os>` aliases, fallback, identity ties) and old ones stay selectable by exact id.
This playbook is written to be executed top to bottom by an agent or a
person; steps marked **user** need a human at the GUI, so an agent stops there and asks.

## 1. Cadence

Run the checker monthly, after each Chrome or Firefox stable (four-week trains) and after each
Apple OS major or minor release:

```sh
uv run scripts/fp-versions.py --vphone myphone
```

One row per target (`chrome/macos`, `chrome/windows`, `chrome/android`, `edge/windows`,
`firefox/macos`, `firefox/windows`, `safari/macos`, `safari/ios`). Only rows marked `stale` or
`missing` need work; the exit status is 1 while any row is `stale`, `missing` or `error`.
`safari/macos` reports the Safari installed on this Mac (the one a capture gets);
`safari/ios` reports the iOS major of the vphone VM named by `--vphone`, and `manual` without it.
For Chrome, `fp-versions.py` counts a major as stable only once an actively serving release of it
reaches at least 50% rollout (`fraction >= 0.5`); smaller early-stable rollouts are shown as
informational notes (e.g. `ok (next: 160 at 0.5% rollout)`) rather than `stale`. Chrome 160 GA is
expected on `2027-01-05`.

## 2. Prerequisites

- `cargo build --release -p kage-toolkit --features browser-fingerprint`, or pass an already-built binary
  with `--kage /opt/homebrew/bin/kage`.
- Host browsers: keep the installed versions untouched when capturing a different release by
  unpacking the vendor's official stable build into a temporary directory and running it with a
  fresh profile; remove it afterwards. Safari updates come with macOS updates (**user**).
- macOS captures run on a second Mac over ssh (send `bash -s` a script on stdin, whatever its login shell is).
  Launch Chrome on macOS with `--use-mock-keychain --password-store=basic` so no keychain prompt
  appears.
- Windows profiles: a Windows 11 host over ssh (no WSL needed; ssh lands in `cmd.exe`)
  online with a logged-in desktop session. The oracle runs on this Mac and Windows browsers
  connect to it over the network (`--remote-host-ip` overrides the auto-detected IPv4 address).
  If Windows Firewall or the VPN blocks TCP or UDP on `--port`, report it; change no firewall rule.
- Agent rules: never `sudo`. Never touch a user's running browser. Keychain trust for macOS Safari
  (the script asks for the password), Play Store sign-in and Host Setup in vphone-launchpad are
  **user** steps.
- If the macOS firewall asks, allow incoming connections for the oracle binary: the Windows host
  and the iOS VM reach it over the LAN, VPN or `bridge100`.

## 3. Desktop

```sh
uv run scripts/fp-capture.py --kage /opt/homebrew/bin/kage --browsers chrome,firefox,safari          # macOS
uv run scripts/fp-capture.py --kage /opt/homebrew/bin/kage --remote WINDOWS_HOST --browsers chrome,edge,firefox  # Windows
```

Pass only the browsers whose rows need work. `--remote` starts Windows browsers over SSH with
PowerShell `-EncodedCommand` and `schtasks /IT` so they run in the logged-in desktop session
(a direct SSH child is killed when the session closes, and `--headless=new` injects
`HeadlessChrome/` into Chromium's `User-Agent`).

## 4. Android Chrome

1. Boot an AVD with a `google_apis_playstore` image, so Play Store keeps Chrome on the current
   stable (installed here: `android-37.0;google_apis_playstore;arm64-v8a`, AVD
   `Pixel_10_KernelSU_Next`):

   ```sh
   ~/Library/Android/sdk/emulator/emulator -avd Pixel_10_KernelSU_Next -no-snapshot-load &
   adb wait-for-device
   adb -s emulator-5554 shell dumpsys package com.android.chrome | grep -m1 versionName
   ```

2. If `versionName` is older than the `chrome/android` stable, update Chrome. Without a Google
   account on the AVD, Aurora Store does it anonymously (no **user** step):

   ```sh
   curl -fLo /tmp/aurora.apk https://f-droid.org/repo/com.aurora.store_76.apk  # newest: f-droid.org/api/v1/packages/com.aurora.store
   adb -s emulator-5554 install -r /tmp/aurora.apk
   adb -s emulator-5554 shell appops set com.aurora.store REQUEST_INSTALL_PACKAGES allow
   ```

   Open Aurora Store, pick **Anonymous**, then
   `adb -s emulator-5554 shell am start -a android.intent.action.VIEW -d 'market://details?id=com.android.chrome' com.aurora.store`
   and press **Update**. Otherwise sign in to Play Store (**user**). Play rolls a major out in
   stages, so it can serve one major below what `fp-versions.py` reports; capture what it serves
   and refresh once the rollout reaches the device.
3. Capture:

   ```sh
   uv run scripts/fp-capture.py --browsers "" --android emulator-5554
   ```

   The script writes Chrome's flags to `/data/local/tmp/chrome-command-line` (restored
   afterwards) and maps `kage-fp.test` to the host (`--android-host`, default `10.0.2.2`).
   Chrome reads that file only on a debuggable image or when it is the debug app; the script
   sets `am set-debug-app --persistent com.android.chrome` for the run and clears it at the end
   (Chrome then shows "Chrome is loading flags from a command-line file"). It also grants
   `ACCESS_LOCAL_NETWORK`, without which Android 17 fails the load with
   `ERR_LOCAL_NETWORK_PERMISSION_MISSING`. If the page still shows a certificate error, enable
   `chrome://flags/#enable-command-line-on-non-rooted-devices` once (**user**) and rerun.

The oracle prints `done chrome-<v>-android` once Chrome has used both TCP and HTTP/3. A run
that ends with only `tcp chrome-<v>-android` still writes a TCP-only profile.

## 5. iOS Safari (vphone)

The VM is a vphone machine (`~/.vphone/machines/myphone`). Driving it needs
`vphone-launchpad` with Host Setup done (**user**); see the upstream install guide,
<https://github.com/Lakr233/vphone-cli/blob/main/Skills/vphone-guest-control/references/install.md>.

1. Start the VM and wait for vphoned:

   ```sh
   vphone-launchpad-cli vm start myphone --wait
   ```

2. Once per VM, trust the kage CA (the per-user CA, stable across runs):

   ```sh
   uv run scripts/fp-capture.py --browsers "" --vphone myphone --vphone-install-ca
   ```

   It calls vphoned's `security.ca_install`. A guest too old for that method gets the CA
   served over HTTP and opened in Safari instead; the script then prints the three Settings
   steps (**user**) and waits for Enter.
3. Capture:

   ```sh
   uv run scripts/fp-capture.py --browsers "" --vphone myphone
   ```

   The script unlocks the guest and turns Auto-Lock off for the run (a dark screen suspends
   Safari), opens `https://kage-<time>.<host-ip-dashed>.sslip.io:4433/` (a name, so the hello
   carries SNI; a fresh one per run, so Safari has no Alt-Svc remembered from an earlier run;
   the guest needs DNS), then restarts Safari for the QUIC pass: iOS Safari keeps its HTTP/2
   connection and uses the learned Alt-Svc only on a new one. It tries the bridge on the NAT
   guest's subnet first (its gateway, found through the guest's DHCP lease in
   `/var/db/dhcpd_leases`; from a NAT guest, UDP to the `en0` address does not arrive), then
   `en0`; `--vphone-host-ip` overrides them. If none is
   reachable, switch the VM to bridged networking while it is stopped
   (`vphone-launchpad-cli exec vm config myphone --network bridged`) and rerun.
4. A new iOS major needs a new VM (`vphone-launchpad-cli vm create <name>`, after checking free
   disk), then steps 1–3 with the new name.

Steps 4 and 5 can run together: `--android emulator-5554 --vphone myphone`.

## 6. Register

1. build.rs embeds every `profiles/*.json`; nothing to register. It orders them desktop first,
   then per browser newest major first; identity matches take the first hit, so a hello equal
   to two majors resolves to the newer one and a mobile capture identical to a desktop one
   resolves to the desktop profile.
2. Update pinned ids:

   ```sh
   rg -n '(chrome|edge|firefox|safari)-[0-9]+-(macos|windows|android|ios)' crates README.md --glob '!*.json'
   ```

   Old majors stay embedded, so pins only break when a file is deleted. Known pins: the README
   examples, `crates/kage-engine/src/fingerprint/public.rs` (`chrome-<v>-windows`), and
   `crates/kage-engine/src/stealth.rs` (`PROFILE_ID`, `USER_AGENT`, `SEC_CH_UA`). The
   `chrome-158-macos` check in `alias_picks_newest_major` intentionally tests that an older major
   stays selectable. The User-Agent strings in the `oracle.rs` tests are independent and stay.

## 7. Verify

```sh
cargo test -p kage-toolkit-engine --features browser-fingerprint fingerprint::
uv run scripts/fp-versions.py --vphone myphone      # refreshed rows read ok
```

`file_names_are_ids` fails when a file name differs from the id inside it.
Live checks:

- Desktop: `uv run scripts/fp-diff.py --quic` (default `--profile chrome-macos`, the newest).
- Mobile: open `https://tls.peet.ws/api/all` in the device browser and compare its `tls.ja4`
  with
  `target/release/kage fp send --profile chrome-<v>-android https://tls.peet.ws/api/all | jq -r .tls.ja4`.
  Same for `safari-<v>-ios`.

## 8. Commit

One commit per refresh: `chore(fp): refresh browser profiles to <list>`.
