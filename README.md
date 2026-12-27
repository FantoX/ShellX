<p align="center">
  <img src="public/ShellX_logo.png" alt="ShellX logo" width="112">
</p>

# ShellX

**Your servers, their files, and their health in one window.**

ShellX is a free SSH workspace for Windows, Linux, and macOS, with public source code. Open a terminal, browse the server's files beside it, copy files between servers, and see which machine needs attention, without switching between programs.

[Website](https://shellx.shubhapratimbiswas.tech/) · [Download](https://github.com/FantoX/ShellX/releases/latest) · [Why ShellX](#why-shellx) · [Get started](#get-started) · [Features](#features) · [Build from source](#build-from-source) · [Support](#support)

![ShellX opens a saved server, shows its files beside the terminal, splits the window, copies a file to another server, checks the health of three servers, and scans them for risky settings](.github/images/demo.gif)

## Why ShellX

- **Stay in one window.** Terminal, files, health, processes, and command history all use the SSH connection you already opened. You install nothing on the server.
- **Copy from server to server.** Send a file or folder from one server to another with a right-click or by dragging it. You don't have to download it and upload it again yourself.
- **Notice problems early.** See CPU, memory, disk, and load for all connected servers together. A read-only scan points out open ports, weak SSH settings, and missing updates.
- **Be careful with production.** Production servers carry a red label, and a bulk command for them or for more than one server only runs after you confirm the targets.
- **Reach everything behind a server.** SSH tunnels, remote desktops, and serial consoles open in the same window as your terminals.
- **Bring your servers along.** ShellX imports your saved connections from MobaXterm and PuTTY, with folders, users, and key files.
- **Keep your passwords yours.** Logins stay on your computer in an encrypted vault. Protect it with a master password, or skip that and let your computer account open it. ShellX needs no account.
- **Use all of it for free, at home and at work.** ShellX has no paid edition and no limit on saved sessions.

### Compared with MobaXterm and PuTTY

| | ShellX | MobaXterm | PuTTY |
| --- | --- | --- | --- |
| Price | Free, also at work | Free Home Edition, Professional $69 per user | Free |
| License | Public source code, no reselling (PolyForm Shield) | Proprietary | Open source, MIT |
| Runs on | Windows, Linux, macOS | Windows | Windows, Unix |
| Saved sessions | No limit | 12 in the Home Edition | Yes |
| Saved passwords | Encrypted vault | Yes, with a master password | No |
| Several sessions in one window | Yes | Yes | No |
| File transfer | Browser beside the terminal | Browser beside the terminal | Separate command-line tools |
| Same command on many servers | Yes | Yes | No |
| SSH tunnels | Yes, up to 50 per session | Yes, 2 in the Home Edition | Yes |
| Serial connections | Yes | Yes | Yes |
| Remote desktop (RDP, VNC) | Yes | Yes | No |
| Graphical programs from the server (X11) | Yes, with a separate X server | Yes, X server included | Yes, with a separate X server |

**Choose MobaXterm** if you want an X server included on Windows. **Choose PuTTY** if you want one small terminal program. **Choose ShellX** if you look after several servers over SSH and want their files, health, security checks, and desktops in the same place on any desktop system.

<sub>Checked in December 2026 against the [MobaXterm editions](https://mobaxterm.mobatek.net/download.html) and the [PuTTY FAQ](https://www.chiark.greenend.org.uk/~sgtatham/putty/faq.html). The pictures on this page show the real app with made-up servers.</sub>

## Get started

Download the newest version for your system from [Releases](https://github.com/FantoX/ShellX/releases/latest). On Windows, run the ShellX setup program, or unpack the portable zip and start `shellx-native.exe`. On Linux, install the `.deb` package or run the AppImage. On macOS, open the `.dmg`. To create a package for your machine or run the application from a checkout, see [Build from source](#build-from-source).

**Updates.** ShellX looks for a newer version when it starts and once a day, and shows an **Update** button at the top of the window when there is one. If you installed it with the Windows setup program, the button downloads the new version, and **Restart to Update** installs it. Everywhere else, the button opens the download page. **About** > **Check for Updates** looks right away, and **Settings** > **Updates** turns the daily check off. ShellX 0.2.0 has no such button yet, so download the next version once by hand.

The packages have no paid certificate yet, so your system warns you at the first start. On Windows, choose **More info**, then **Run anyway**. On macOS, try to open ShellX once, then go to **System Settings** > **Privacy & Security**, scroll down, and choose **Open Anyway**.

1. Open ShellX. A short tour shows what it can do. Then create a master password for your saved sessions and SSH credentials, or choose **Skip for Now** and set one later in **Settings**.
2. Import your connections from MobaXterm or PuTTY, or select **New Session**. Enter the server address, port, and username, then choose password or private-key authentication.
3. Select **Save & Connect**. Your profile appears in **Sessions**, where you can group it, mark it as a favorite, or reopen it later.
4. Click **SFTP** in the terminal toolbar to browse files beside the shell, or choose **Health** to see resource usage for your connected servers.

To work locally without a server, open the arrow beside **+** in the tab bar and select an available shell.

## Features

### Connections and terminal workspace

![A terminal on web-01 with the files of the same server open beside it](.github/images/terminal-files.png)

- Import saved SSH, Telnet, raw TCP, RDP, and VNC connections from **MobaXterm** and SSH, Telnet, raw TCP, and serial connections with their tunnels from **PuTTY**. ShellX finds them on your computer, or reads a `MobaXterm.ini`, `.mxtsessions`, or PuTTY `.reg` file. It does not copy passwords and asks for one when you first connect.
- Save **SSH, Telnet, raw TCP, serial, RDP, and VNC** profiles with folders, favorites, recent sessions, and environment labels such as Development, Staging, and Production.
- Use SSH passwords or private keys with optional passphrases. Leave the username blank if you want ShellX to ask when you connect.
- Open multiple terminals, reorder or duplicate tabs, and split the workspace to work side by side. The active server is highlighted with its name, address, user, and environment.
- Copy selected text, double-click a path to select it, and copy or save terminal transcripts from the tab menu.
- Configure SSH keepalive and automatic reconnect. After reconnecting, ShellX can return to the last directory it recognized from a supported shell prompt.
- Reorder the activity bar and use **View** to hide panels you rarely use. Resize the sidebar and bottom panel as needed.

### Tunnels, remote desktops, and serial ports

- **SSH tunnels:** Open **Tunnels** in the activity bar while a server is connected. A local tunnel brings a database or web page behind the server to your computer, a remote tunnel does the opposite, and a SOCKS proxy reaches everything that the server reaches. Tunnels can start with their session, and the panel shows how much they carry and why a connection failed.
- **Remote desktop (RDP):** Open the desktop of a Windows computer, or of a Linux server with xrdp, in a tab that sets the size of the desktop. You can copy and paste text in both directions. ShellX shows the fingerprint of an unknown or changed certificate and sends no password until you trust it. Sound, printers, and shared drives are not supported.
- **Remote desktop (VNC):** Works with servers that use the plain VNC password or none. VNC does not encrypt the connection, so use a tunnel outside of networks that you trust.
- **X11 forwarding:** Turn it on in an SSH profile to show windows of graphical programs from the server. Your computer needs an X server: [VcXsrv](https://github.com/marchaesen/vcxsrv) on Windows, which ShellX starts by itself, or [XQuartz](https://www.xquartz.org) on macOS. Most Linux desktops already have one.
- **Serial ports:** Open the console of a switch, router, or board with the speed, data bits, stop bits, parity, and flow control that it needs.
- Press **Ctrl+Alt+Home** to take the keyboard back from a remote desktop.

### Remote files and transfers

![Two servers side by side in the SFTP workspace while a database dump is copied from one to the other](.github/images/server-copy.png)

| Task | What ShellX provides |
| --- | --- |
| Browse files | Open a resizable browser beside the active SSH terminal or open multiple remote servers in the full **SFTP** workspace. Sort and search directory listings, inspect properties, and enable **Follow terminal path** to track a supported shell’s working directory. |
| Manage files | Create or rename files and folders, delete files or empty directories, change permissions, copy a remote path, or insert it into the terminal. Compare two small UTF-8 text files using the built-in diff view. |
| Edit with a local app | Open a remote file in the default program, a text editor, or an app you choose. ShellX downloads a temporary copy and watches it for changes to upload back while the SSH connection is available. |
| Transfer files | Use the upload and download controls of a remote browser. The shared queue shows active transfers, progress, speed, and estimated time where available, with pause, resume, and cancel controls for local transfers. |
| Copy between servers | Drag items between remote browsers or use **Send to Server**. ShellX can copy directly between compatible servers and otherwise relays through your computer. When a destination name already exists, choose to rename the incoming copy, overwrite, or cancel. |
| Connect when SFTP is unavailable | ShellX can use POSIX shell commands over the existing SSH connection for file browsing and transfers. The server must allow command execution with that account. ShellX remembers the working method per host, port, and login and tries it first next time. |

### Health, processes, and security reports

| Server Health | Security Scanner | Task Manager |
| --- | --- | --- |
| <img src=".github/images/health.png" alt="CPU, memory, disk, load, uptime, and network totals of two servers" width="260"> | <img src=".github/images/security.png" alt="Findings of a scan, such as a reachable database port and allowed root login" width="260"> | <img src=".github/images/tasks.png" alt="Resource use of a server and its processes, with buttons to stop them" width="260"> |

- **Server Health** shows available CPU, RAM, disk, swap, load, uptime, SSH response time, and network totals for bytes received and sent. Choose servers to monitor and refresh manually or automatically.
- **Task Manager** lists remote processes with search and sorting by CPU or memory. Send **TERM** or **KILL** after reviewing the selected process and confirming the action.
- **Security Scanner** runs read-only checks on connected SSH hosts. Choose **Quick**, **Standard**, or **Deep**, and optionally include UDP listeners. Reports can include listening ports, SSH settings, firewall signals, package updates, TLS certificate dates, and kernel hardening indicators.
- Review scan coverage, evidence, severity, and warnings for each target. Export results as **JSON** or **CSV**. Available checks depend on the remote OS, installed tools, and permissions.
- When one server is open in several tabs, **Bulk**, **Security**, and **Health** show a single entry for that endpoint.

### Snippets, bulk commands, and audit history

![One command run on three production servers, with the output of each server](.github/images/bulk.png)

- Browse the command library or save your own snippets. Copy a command, insert it at the prompt, or run it in the active terminal.
- Use **Bulk** to paste or execute the same input across selected live servers. ShellX shows the target list and prompts for review when production targets or potentially destructive commands are involved.
- Search the **Logs** panel by server, session, terminal, or command. Review grouped activity, filter by risk, adjust retention, and copy or export the command audit as CSV.

### Optional AI assistant

Connect **OpenAI**, **Anthropic**, **Gemini**, or **Ollama** to explain terminal output, troubleshoot errors, or draft commands. Configure the provider, model, context size, and streaming in an AI profile. Suggested commands can be copied or reviewed and run from the panel. An optional read-only command policy limits automatic execution.

AI requests can include recent output from the active terminal. Review that context before using a hosted provider, especially when working with production data. API keys entered in the dedicated key field are stored in the encrypted vault.

### Close, restore, and exit

Closing the window keeps your tabs, sessions, and transfers running.

| Platform | Reopen ShellX |
| --- | --- |
| Windows | Use the tray icon, or start ShellX again. |
| macOS | Use the menu bar or Dock. |
| Linux | Restore the minimized window from the taskbar. |

Choose **Exit ShellX** from the tray menu to disconnect and quit. On Windows and Linux, you can also right-click the window’s close button and select **Exit ShellX**. On macOS, use **Command+Q**.

## Platform support

These are the build targets and local terminal capabilities configured in this repository. Package availability depends on the release or build you have.

| Platform | Configured architectures | Local terminal options |
| --- | --- | --- |
| Windows | x64, ARM64, 32-bit x86 | x64 bundles Bash, Git, Zsh, and common Unix tools. ARM64 bundles Bash and Git. Both offer Command Prompt, Windows PowerShell, and detected WSL distributions where installed. The 32-bit build supports remote sessions only. |
| Linux | x64, ARM64 | Bash and Zsh where installed. **Administrator Shell** is available when ShellX finds a system installation of `sudo`. |
| macOS | Intel x64, Apple Silicon ARM64, universal | Bash and Zsh where installed. **Administrator Shell** is available when ShellX finds a system installation of `sudo`. |

Windows x64 and ARM64 provide **Command Prompt (Admin)** and **Windows PowerShell (Admin)** through the bundled launcher. Windows asks for UAC approval and opens the elevated shell inside its own ShellX tab. **Git Bash** uses an installed Git for Windows when available and otherwise uses the bundled copy. The WSL menu shows the default and named distributions when detected.

The bundled Windows tools work offline after installation. Their upstream licenses and source references ship in the `local-shell` folder of the installation. [Git for Windows](https://github.com/git-for-windows/git/releases/tag/v2.56.1.windows.1) · [MSYS2 Zsh](https://packages.msys2.org/packages/zsh) · [gsudo](https://github.com/gerardog/gsudo/releases/tag/v2.6.1)

## Keyboard shortcuts

Use **Ctrl** on Windows and Linux or **Command** on macOS.

| Shortcut | Action |
| --- | --- |
| Ctrl/Command + Shift + P | Open the command palette |
| Ctrl/Command + N | Create a session |
| Ctrl/Command + W | Close the active terminal tab |
| Ctrl/Command + B | Toggle the sidebar |
| Ctrl/Command + backtick | Toggle the bottom panel |
| Ctrl/Command + Shift + E | Open Sessions |
| Ctrl/Command + Shift + M | Open Security Scanner when visible |
| Ctrl/Command + plus, minus, or 0 | Increase, decrease, or reset terminal font size |

## Security and local data

- **Session vault.** ShellX stores saved profiles and SSH credentials locally in an AES-256-GCM encrypted vault with a key derived from your master password using scrypt. Optional auto-unlock stores the vault key using OS credential encryption where available. Keep your master password safe. ShellX cannot recover it for you.
- **Without a master password.** The vault stays encrypted with a random key that your operating system protects for your computer account. Anyone who can use that account can open ShellX, and the vault cannot be opened from another account or computer.
- **Server identity.** ShellX checks each SSH server key against your OpenSSH `known_hosts` file before it sends credentials. It asks before it trusts a new server, and it refuses a server whose key has changed.
- **Desktop controls.** The interface runs in the system's web view without file, shell, or network access of its own. SSH, native file dialogs, and credential operations run in the Rust host. Use SSH when you need encrypted transport. Telnet and raw TCP are available for systems that require them.
- **Update check.** To look for a newer version, ShellX asks the release page of this repository on GitHub. GitHub sees your internet address and your ShellX version, as with any download, and nothing about you or your servers. ShellX accepts an update only over an encrypted connection to GitHub.
- **Operational records.** Command audit history and UI preferences are stored in the local app profile. **Lock Vault** disconnects sessions. **Reset App Data** removes saved profiles, credentials, AI profiles, and local ShellX data.

### Coming from ShellX 0.1

ShellX 0.2 replaces the Electron version. On its first start it offers to bring over your sessions, credentials, AI profiles, settings, snippets, and history. Your master password stays the same. The older version and its data are not changed, so you can keep using it or uninstall it. On Windows its shortcuts are renamed to **ShellX (previous version)**. On Linux and macOS, enter your AI keys again.

## Build from source

You need **Node.js 22.15 or newer**, **npm**, and **Rust 1.97 or newer**, plus the build tools of your system:

| Platform | Also install |
| --- | --- |
| Windows | Visual Studio Build Tools with the C++ workload. WebView2 is part of Windows 11. ARM64 packages also need its ARM64 build tools and Clang. |
| Ubuntu or Debian | `libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev patchelf xdg-utils build-essential` |
| macOS | Xcode command line tools |

```sh
npm ci
npm run dev
```

| Command | What it does |
| --- | --- |
| `npm run dev` | Build the interface and start ShellX from source |
| `npm run typecheck` | Check the TypeScript types |
| `npm run lint` | Check the format of the Rust code and run Clippy |
| `npm test` | Run the interface tests and the Rust tests |
| `npm run test:e2e` | Drive the real app from start to finish, on Windows or Linux |
| `npm run build` | Build the optimized program without packaging it |
| `npm run dist` | Build the packages for your system |

The end-to-end tests use a temporary data folder and their own test servers. They never read your sessions or your `known_hosts` file. On Windows, `services.mjs` also tests the bundled shells, which `npm run dist` downloads.

### Package the desktop app

Packages go to `dist/`. Build them on the system they are for.

| Platform | Commands | Packages |
| --- | --- | --- |
| Windows | `npm run dist:win:x64`, `dist:win:arm64`, `dist:win:ia32` | Setup program and portable zip |
| Linux | `npm run dist:linux` | `.deb` and AppImage |
| macOS | `npm run dist:mac:arm64`, `dist:mac:x64`, `dist:mac:universal` | `.dmg` |

The first Windows package downloads and verifies the bundled shell archives. Packages are not signed with a certificate unless you configure one:

- **Windows:** add the certificate to the personal store of your user account and set `SHELLX_SIGN_THUMBPRINT` to its thumbprint. `SHELLX_SIGN_TIMESTAMP_URL` changes the time server.
- **macOS:** set `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, and `APPLE_TEAM_ID`. The package is then notarized too.

### Releases

Every push to `main` is tested on Windows and Linux. If all tests pass, GitHub builds the packages and publishes them as a new [release](https://github.com/FantoX/ShellX/releases). Then ShellX is tested on a Mac, and the files for macOS are added to the same release. GitHub does not always have a free Mac, so these can come later. Changes to documents alone do not start a release, and neither does a commit with `[skip ci]` in its message.

The last number of the version goes up by itself. For a bigger step, run `node scripts/version.cjs set 0.3.0` with the new version and commit the result.

### Project layout

ShellX uses Tauri, Rust, React, TypeScript, and xterm.js.

| Folder | Contents |
| --- | --- |
| `src/` | The interface. `src/host/` is its only connection to the Rust side. |
| `src-tauri/src/` | The host: windows, vault, SSH, files, local shells, monitoring, and AI providers |
| `src-tauri/crates/` | Self-contained parts of the host, such as the security report and the Telnet protocol |
| `tests/ui/`, `tests/e2e/` | Interface tests and end-to-end tests. Rust tests are beside the code they check. |
| `scripts/` | Packaging, release versions, and the bundled Windows shells |
| `docs/` | The website. GitHub Pages publishes this folder as it is. |

## Support

ShellX is built by Shubha Pratim Biswas (FantoX). [FantoX on GitHub](https://github.com/FantoX/)

- **Bugs:** [Fill in the bug form](https://github.com/FantoX/ShellX/issues/new?template=bug.yml), or [send an email](mailto:shubhapratimbiswas@gmail.com) if you have no GitHub account. Include the ShellX version from **About** and the steps to see the problem again, and remove credentials from any output.
- **Security problems:** Please do not open a public issue. [Send an email](mailto:shubhapratimbiswas@gmail.com?subject=ShellX%20security) instead.
- **News:** Each [release](https://github.com/FantoX/ShellX/releases) lists what has changed.

## License

Copyright 2026 Shubha Pratim Biswas.

ShellX is available under the [PolyForm Shield License 1.0.0](LICENSE). Everyone may use it for free, companies included, and may change it for their own use. You may not sell ShellX or offer a product that competes with it, whether for money or for free. If you pass on a copy, the license and the copyright notice must go with it. For anything else, [ask for permission](mailto:shubhapratimbiswas@gmail.com) first.

This is a summary. Only the license text counts.

The libraries and the bundled Windows tools belong to their authors and keep their own licenses.
