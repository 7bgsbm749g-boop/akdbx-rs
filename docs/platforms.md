# Platforms

The [support matrix](support-matrix.md) has the full list per route and platform.

- **macOS** (0.43.0+): local browser broker, with native Unix peer
  checks, private HTTPS unlock and encrypted vault writes. The native host supports Chrome, Edge, Helium
  and Firefox 153+ (0.47.0+); Chromium and Brave are supported from 0.49.0. From 0.49.0, guided setup
  installs a login LaunchAgent, the broker locks on macOS screen-lock notifications, and the QR importer
  also registers for Chromium and Brave. From 0.50.1, Chromium CDP also supports private profiles and profile slots
  (guided setup does not configure it), and native field pins use Accessibility, except for passwords. Numeric
  window delivery is unavailable. Safari needs a signed Apple app wrapper and is not built. See
  [macOS setup and limits](macos.md).
- **Linux** (X11 or Wayland desktop): the original platform. The [quick start](quick-start.md) and the [VPS setup reference](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/vps-setup.md)
  describe it. The unlock page is the same loopback HTTPS page as on Windows
  (0.23.0+), optionally reached from other tailnet devices through Tailscale
  Serve or from any device through the akdbx relay (0.26.0+), or the earlier
  Tailscale Serve Unix-socket route.
- **Windows** (0.17.0+): native broker and browser fills. It uses local named pipes, Windows
  access checks, a loopback HTTPS page (from 0.22.0 also reachable from other
  tailnet devices through Tailscale Serve, from 0.26.0 from any device through
  the akdbx relay), native field pins for Win32 Edit (0.44.0), WinForms and WPF (0.50.1) controls,
  and directed Unicode window messages for native-app username, TOTP and SMS code fills. UWP, WinUI
  and Qt controls are not proven. See [Windows setup and validation](windows.md)
  for browser and engine requirements, limits and pending checks. The Linux
  broker-socket and Unix-socket unlock notes below do not describe the Windows
  transport. [Private HTTPS pages](private-pages.md) describes the unlock
  page for both platforms.
- **Android devices and emulators** (0.36.0+) support verified app fields and
  Chrome pages on a Linux broker, and on a macOS broker for attached devices
  (after 0.50.1). Version 0.50.1 adds generated
  passwords, SMS codes, card and identity fields, and Chrome read pins for
  shown-once secrets and authenticator enrollment. The managed emulator needs
  Linux (`android_managed_emulators` in `status`). A Windows broker has no
  end-to-end proof. [Android setup and operations](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/android.md)
