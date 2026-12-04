# Nameless Labs Admin Desktop

This Electron wrapper opens the hosted Admin Console at:

https://admin.namelesslabs.in.net

It does not run a local copy of the dashboard or Supabase. A working internet connection is required, and the same hosted login and permissions apply.

## Build on Windows

1. Install Node.js 22 or newer.
2. Clone this repository and open a terminal in its root.
3. Run `npm install`.
4. Run `npm run desktop:dist`.
5. Find the Windows installer in `release/`.

The NSIS installer creates Start Menu and desktop shortcuts. It installs per-user and can be installed in a custom folder.

## Download a build from GitHub Actions

After the workflow named **Build Windows Desktop App** finishes successfully, open its workflow run and download the **Nameless-Labs-Admin-Windows** artifact. It contains the Windows installer.

## Security

The app does not bundle Supabase service-role keys or admin passwords. Authentication remains on the hosted admin site. The Electron window disables Node integration, enables context isolation and sandboxing, keeps navigation on the trusted admin domain, and opens external web links in the system browser.
