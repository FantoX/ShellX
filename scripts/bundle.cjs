// Builds the packages of ShellX for the current system and copies them to dist/:
//   Windows  setup program and portable zip, with the bundled local shells
//   Linux    .deb and AppImage
//   macOS    .dmg
// `--target <triple>` picks another processor; other options go to the Tauri CLI.
//
// Signing is off unless it is configured. Windows: SHELLX_SIGN_THUMBPRINT names a
// certificate in the personal store of the current user. macOS: the APPLE_* variables of Tauri.
const { execFileSync } = require('node:child_process');
const { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { path7za } = require('7zip-bin');
const { prepareLocalShell } = require('./local-shell.cjs');

const root = path.resolve(__dirname, '..');
const kinds = { win32: ['nsis'], linux: ['deb', 'appimage'], darwin: ['app', 'dmg'] }[process.platform];
const arches = { x86_64: 'x64', aarch64: 'arm64', i686: 'ia32' };

function windowsSigning() {
  const thumbprint = process.env.SHELLX_SIGN_THUMBPRINT;
  if (!thumbprint) return {};
  if (!/^[\da-f]{40}$/i.test(thumbprint)) throw new Error('SHELLX_SIGN_THUMBPRINT is not a certificate thumbprint.');
  return {
    certificateThumbprint: thumbprint,
    digestAlgorithm: 'sha256',
    timestampUrl: process.env.SHELLX_SIGN_TIMESTAMP_URL ?? 'http://timestamp.digicert.com'
  };
}

// Macs with an Apple processor refuse downloaded programs without any signature. "-" is one without a certificate.
function macSigning() {
  return process.env.APPLE_SIGNING_IDENTITY || process.env.APPLE_CERTIFICATE ? {} : { signingIdentity: '-' };
}

// Tauri signs only the copy inside the setup program.
function signForPortable(file, { certificateThumbprint: thumbprint, timestampUrl }) {
  if (!thumbprint) return;
  const quote = value => `'${value.replaceAll("'", "''")}'`;
  execFileSync('powershell.exe', ['-NoProfile', '-Command', `$ErrorActionPreference = 'Stop'
    $signed = Set-AuthenticodeSignature -LiteralPath ${quote(file)} -Certificate (Get-Item Cert:\\CurrentUser\\My\\${thumbprint}) \`
      -HashAlgorithm SHA256 -TimestampServer ${quote(timestampUrl)}
    if (-not $signed.SignerCertificate) { throw $signed.StatusMessage }`], { stdio: 'inherit' });
}

(async () => {
  const args = process.argv.slice(2);
  const at = args.indexOf('--target');
  const target = at < 0 ? undefined : args[at + 1];
  const arch = target ? arches[target.split('-')[0]] : process.arch;
  // Tauri would copy the shells on every normal build if tauri.conf.json named them.
  const shell = process.platform === 'win32' ? await prepareLocalShell(arch) : undefined;
  const output = path.join(root, 'src-tauri', 'target', target ?? '', args.includes('--debug') ? 'debug' : 'release');
  const bundles = path.join(output, 'bundle');
  rmSync(bundles, { recursive: true, force: true });

  const signing = windowsSigning();
  const work = mkdtempSync(path.join(tmpdir(), 'shellx-bundle-'));
  try {
    const config = path.join(work, 'bundle.json');
    writeFileSync(config, JSON.stringify({
      bundle: {
        active: true,
        targets: kinds,
        resources: shell ? { [`${shell.replaceAll('\\', '/')}/`]: 'local-shell/' } : {},
        windows: signing,
        macOS: macSigning()
      }
    }));
    const cli = require.resolve('@tauri-apps/cli/tauri.js');
    execFileSync(process.execPath, [cli, 'build', '--config', config, ...args, '--', '--locked'],
      { cwd: root, stdio: 'inherit' });
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  const dist = path.join(root, 'dist');
  mkdirSync(dist, { recursive: true });
  const packages = kinds.filter(kind => kind !== 'app').flatMap(kind => readdirSync(path.join(bundles, kind))
    .filter(name => /\.(exe|deb|AppImage|dmg)$/.test(name)).map(name => path.join(bundles, kind, name)));
  for (const file of packages) copyFileSync(file, path.join(dist, path.basename(file)));
  const names = packages.map(file => path.basename(file));

  if (process.platform === 'win32') {
    const name = names[0].replace(/-setup\.exe$/, '-portable.zip');
    signForPortable(path.join(output, 'shellx-native.exe'), signing);
    rmSync(path.join(dist, name), { force: true });
    execFileSync(path7za, ['a', '-tzip', '-mx=5', '-bso0', '-bsp0', path.join(dist, name), 'shellx-native.exe',
      ...(shell && existsSync(path.join(output, 'local-shell')) ? ['local-shell'] : [])], { cwd: output, stdio: 'inherit' });
    names.push(name);
  }
  console.log(`\nIn ${dist}:\n${names.map(name => `  ${name}`).join('\n')}`);
})().catch(error => { console.error(error.message); process.exitCode = 1; });
