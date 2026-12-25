const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { createReadStream, createWriteStream } = require('node:fs');
const { access, copyFile, mkdir, rename, rm, writeFile } = require('node:fs/promises');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const { createZstdDecompress } = require('node:zlib');
const { path7za } = require('7zip-bin');

const cache = path.resolve(__dirname, '../.cache/local-shell');
// In Git Bash, plain "tar" is a different program that takes "C:" for the name of a computer.
const tar = process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32', 'tar.exe') : 'tar';
const release = 'https://github.com/git-for-windows/git/releases/tag/v2.56.1.windows.1';
const gitPackages = {
  x64: ['PortableGit-2.56.1-64-bit.7z.exe', '9dd04a608ceb5f6ab32a73709e0ecb159d211da71b697c45ff81f6dd0c6b49c7'],
  arm64: ['PortableGit-2.56.1-arm64.7z.exe', '0dca0d9f760924a7e6752235d7dd6eb1a9b508ee714b6ed15d89252e5a58c5c9']
};
const zshPackage = ['zsh-5.9.2-1-x86_64.pkg.tar.zst', '9a134200a152d90a0f1820d6aa74c3369d8539c068b523852549d74b16739fa8'];
const sevenZipRelease = '26.06';
const sevenZipWindows = ['7zr.exe', 'e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc'];
const gsudoVersion = 'v2.6.1';
const gsudoRelease = 'https://github.com/gerardog/gsudo/releases';
const gsudoZip = ['gsudo.portable.zip', '21130bf178d7b9891207f00bff56f05b6b363ce9cec7b2d084e45fb12ee51f44'];
const gsudoLicense = ['LICENSE.txt', '1030d19bfd447af536fe875d8d7acb1e1d2adf53705585f22d482097a8a35aba'];

async function verify(file, expected) {
  const hash = createHash('sha256');
  for await (const buffer of createReadStream(file)) hash.update(buffer);
  if (hash.digest('hex') !== expected) throw new Error(`SHA-256 mismatch for ${path.basename(file)}`);
}

async function fetchArchive([name, digest], baseUrl, cacheName = name) {
  const file = path.join(cache, cacheName);
  const cached = await access(file).then(() => true, () => false);
  if (cached) {
    await verify(file, digest);
    return file;
  }

  const partial = `${file}.${process.pid}.part`;
  try {
    const response = await fetch(`${baseUrl}/${name}`, { signal: AbortSignal.timeout(180_000) });
    if (!response.ok || !response.body) throw new Error(`Download failed for ${name} (HTTP ${response.status})`);
    await pipeline(response.body, createWriteStream(partial));
    await verify(partial, digest);
    await rename(partial, file);
    return file;
  } finally {
    await rm(partial, { force: true });
  }
}

async function portableGitExtractor(arch) {
  if (arch !== 'arm64') return path7za;
  // Portable Git ARM64 uses an executable filter that the bundled 7za cannot decode.
  if (process.platform !== 'win32') return '7zz';
  return fetchArchive(sevenZipWindows, `https://github.com/ip7z/7zip/releases/download/${sevenZipRelease}`, `7zr-${sevenZipRelease}.exe`);
}

async function prepareLocalShell(arch) {
  if (!Object.hasOwn(gitPackages, arch)) return undefined;
  const shellKey = arch === 'x64' ? zshPackage[1].slice(0, 12) : 'base';
  const target = path.join(cache, `package-git-${arch}-${gitPackages[arch][1].slice(0, 12)}-${shellKey}-${gsudoZip[1].slice(0, 12)}`);
  if (await access(path.join(target, 'ShellX-runtime.txt')).then(() => true, () => false)) return target;

  console.log(`Preparing the bundled Windows ${arch} shell...`);
  await mkdir(cache, { recursive: true });
  const git = await fetchArchive(gitPackages[arch], release.replace('/tag/', '/download/'));
  const staging = `${target}.${process.pid}.staging`;
  const zshTar = `${staging}.tar`;
  await mkdir(staging, { recursive: true });
  try {
    const extractor = await portableGitExtractor(arch);
    execFileSync(extractor, ['x', '-y', `-o${staging}`, git]);
    let notices = `Git for Windows 2.56.1\nRelease and upstream source: ${release}\n`;
    if (arch === 'x64') {
      const zsh = await fetchArchive(zshPackage, 'https://repo.msys2.org/msys/x86_64');
      // Preserve normal Zsh dotfiles while opening directly to a prompt on first use.
      await pipeline(createReadStream(zsh), createZstdDecompress(), createWriteStream(zshTar));
      execFileSync(tar, ['-xf', zshTar, '-C', staging, '--exclude=usr/share/zsh/scripts/newuser', 'usr', 'etc']);
      notices += '\nMSYS2 Zsh 5.9.2-1\nUpstream source: https://repo.msys2.org/msys/sources/zsh-5.9.2-1.src.tar.zst\n';
    }
    const gsudo = await fetchArchive(gsudoZip, `${gsudoRelease}/download/${gsudoVersion}`, `gsudo-${gsudoVersion}.portable.zip`);
    const license = await fetchArchive(gsudoLicense, `https://raw.githubusercontent.com/gerardog/gsudo/${gsudoVersion}`, `gsudo-${gsudoVersion}.LICENSE.txt`);
    const gsudoDirectory = path.join(staging, 'gsudo');
    execFileSync(path7za, ['e', '-y', `-o${gsudoDirectory}`, gsudo, `${arch}/gsudo.exe`]);
    await access(path.join(gsudoDirectory, 'gsudo.exe'));
    await copyFile(license, path.join(gsudoDirectory, 'LICENSE.txt'));
    notices += `\ngsudo ${gsudoVersion}\nRelease and upstream source: ${gsudoRelease}/tag/${gsudoVersion}\n`;
    await writeFile(path.join(staging, 'ShellX-runtime.txt'), notices);
    try {
      await rename(staging, target);
    } catch (error) {
      await access(path.join(target, 'ShellX-runtime.txt')).catch(() => { throw error; });
    }
    return target;
  } finally {
    await rm(staging, { recursive: true, force: true });
    await rm(zshTar, { force: true });
  }
}

module.exports = { prepareLocalShell };
