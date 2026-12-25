// The version of a release.
//   node scripts/version.cjs next         prints the version that the next release gets
//   node scripts/version.cjs set <x.y.z>  writes a version to all files that contain it
//
// A higher version in package.json wins, so change it there for a bigger release.
// Otherwise the last number of the newest release tag goes up by one.
const { execFileSync } = require('node:child_process');
const { readFileSync, writeFileSync } = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const read = file => readFileSync(path.join(root, file), 'utf8');
const parse = version => /^v?(\d+)\.(\d+)\.(\d+)$/.exec(version)?.slice(1).map(Number);
const compare = (a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

function nextVersion(source, tags) {
  const own = parse(source);
  if (!own) throw new Error(`package.json has no version like 1.2.3: ${source}`);
  const newest = tags.map(parse).filter(Boolean).sort(compare).at(-1);
  if (!newest || compare(own, newest) > 0) return own.join('.');
  return [newest[0], newest[1], newest[2] + 1].join('.');
}

function setVersion(version) {
  if (!parse(version) || version.startsWith('v')) throw new Error(`Not a version like 1.2.3: ${version}`);
  const change = (file, pattern) => {
    const text = read(file);
    if (!pattern.test(text)) throw new Error(`Found no version in ${file}`);
    writeFileSync(path.join(root, file), text.replace(pattern, (_, before) => `${before}${version}"`));
  };
  change('package.json', /^(  "version": ")[^"]*"/m);
  change('package-lock.json', /^(  "version": ")[^"]*"/m);
  change('package-lock.json', /^(      "name": "shellx",\r?\n      "version": ")[^"]*"/m);
  change('src-tauri/Cargo.toml', /^(version = ")[^"]*"/m);
  change('src-tauri/Cargo.lock', /^(name = "shellx-native"\r?\nversion = ")[^"]*"/m);
}

module.exports = { nextVersion };

if (require.main === module) {
  const [command, version] = process.argv.slice(2);
  if (command === 'next') {
    const tags = execFileSync('git', ['tag', '--list', 'v*'], { cwd: root, encoding: 'utf8' }).split(/\r?\n/);
    console.log(nextVersion(JSON.parse(read('package.json')).version, tags));
  } else if (command === 'set' && version) setVersion(version);
  else {
    console.error('Usage: version.cjs next | set <x.y.z>');
    process.exitCode = 1;
  }
}
