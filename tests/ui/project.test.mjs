import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { load } from './load.mjs';

const root = new URL('../../', import.meta.url);
const read = (file) => readFileSync(new URL(file, root), 'utf8');

test('the Rust host knows every channel of the interface', () => {
  const names = Object.values(load('src/host/channels.ts').IPC_CHANNELS).flatMap(Object.values);
  assert.equal(new Set(names).size, names.length, 'channel names must be unique');
  const folder = new URL('src-tauri/src/', root);
  const host = readdirSync(folder, { recursive: true }).filter((name) => name.endsWith('.rs'))
    .map((name) => read(`src-tauri/src/${name.replaceAll('\\', '/')}`)).join('\n');
  assert.deepEqual(names.filter((name) => !host.includes(`"${name}"`)), []);
});

test('questions wait for an answer', () => {
  // Tauri replaces these. Its window.confirm returns a promise, and that always looks like a yes.
  const files = readdirSync(new URL('src/', root), { recursive: true }).filter((name) => /\.tsx?$/.test(name));
  assert.deepEqual(files.filter((name) => /\b(confirm|alert|prompt)\(/.test(read(`src/${name.replaceAll('\\', '/')}`).replaceAll('dialog.confirm(', ''))), []);
});

test('the page and the window allow the same sources', () => {
  const page = read('index.html').match(/content="(default-src[^"]*?);?"/)[1];
  assert.equal(page, JSON.parse(read('src-tauri/tauri.conf.json')).app.security.csp);
});

test('versions agree and the icons exist', () => {
  const { version } = JSON.parse(read('package.json'));
  const { bundle, version: source } = JSON.parse(read('src-tauri/tauri.conf.json'));
  assert.equal(source, '../package.json');
  assert.equal(read('src-tauri/Cargo.toml').match(/^version = "(.*)"/m)[1], version);
  for (const icon of [...bundle.icon, bundle.windows.nsis.installerIcon]) {
    assert.ok(existsSync(fileURLToPath(new URL(`src-tauri/${icon}`, root))), icon);
  }
  assert.ok(existsSync(fileURLToPath(new URL('public/ShellX_logo.png', root))));
});

test('the website has its files and links to packages that a release has', () => {
  const page = read('docs/index.html');
  const own = [...page.matchAll(/(?:src|href|poster)="(?!https:|mailto:|#)([^"]+)"/g)].map((match) => match[1]);
  const site = `https://${read('docs/CNAME').trim()}/`;
  for (const name of ['canonical" href', 'og:url" content']) assert.ok(page.includes(`${name}="${site}"`), name);
  const shared = page.split(`og:image" content="${site}`)[1].split('"')[0];
  for (const file of [...own, shared]) assert.ok(existsSync(fileURLToPath(new URL(`docs/${file}`, root))), file);
  const workflow = read('.github/workflows/shellx.yml');
  const packages = [...page.matchAll(/data-asset="([^"]+)"/g)].map((match) => match[1]);
  assert.ok(packages.length > 0);
  assert.deepEqual(packages.filter((name) => !workflow.includes(`$files""${name})`)), []);
});

test('a release gets the next free version', () => {
  const { nextVersion } = createRequire(import.meta.url)('../../scripts/version.cjs');
  assert.equal(nextVersion('0.2.0', []), '0.2.0');
  assert.equal(nextVersion('0.2.0', ['v0.2.0']), '0.2.1');
  assert.equal(nextVersion('0.2.0', ['v0.2.9', 'v0.2.10', 'v0.1.99', 'other']), '0.2.11');
  assert.equal(nextVersion('0.3.0', ['v0.2.10']), '0.3.0');
  assert.throws(() => nextVersion('next', []));
});
