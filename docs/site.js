// The page works without this file. It adds the parts of the film, marks the
// current section, and points the downloads at the files of the newest release.
const releases = 'https://api.github.com/repos/FantoX/ShellX/releases/latest';
const chapters = [[0, 'Open a server'], [4.06, 'Browse its files'], [7.02, 'Split the window'], [11.59, 'Send a file'], [16.81, 'Check health'], [20.57, 'Find risks']];

const film = document.querySelector('.film');
const video = film.querySelector('video');
const toggle = film.querySelector('.film-toggle');
const still = matchMedia('(prefers-reduced-motion: reduce)');
let stopped = still.matches;

const buttons = chapters.map(([start, name]) => {
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = name;
  button.addEventListener('click', () => { video.currentTime = start + 0.02; play(); });
  return button;
});
film.querySelector('.chapters').append(...buttons);
film.classList.add('has-tabs');
video.controls = false;
toggle.hidden = false;

// The servers behind the headline (servers.js) rest and move together with the film.
function rest(value) {
  stopped = value;
  document.dispatchEvent(new CustomEvent('rest', { detail: value }));
}
function play() {
  rest(false);
  // A browser may refuse to play. The button then still shows "Play".
  video.play().catch(show);
}
function show() {
  const time = video.currentTime;
  const current = chapters.findLastIndex(([start]) => time >= start);
  buttons.forEach((button, i) => {
    const end = chapters[i + 1]?.[0] ?? video.duration;
    current === i ? button.setAttribute('aria-current', 'true') : button.removeAttribute('aria-current');
    button.style.setProperty('--done', i === current && end ? Math.min(1, (time - chapters[i][0]) / (end - chapters[i][0])) : 0);
  });
  film.classList.toggle('is-paused', video.paused);
  toggle.setAttribute('aria-label', (video.paused ? 'Play' : 'Pause') + (still.matches ? ' the film' : ' the film and the background'));
}
const follow = () => { show(); if (!video.paused) requestAnimationFrame(follow); };
video.addEventListener('play', follow);
for (const event of ['pause', 'seeked', 'loadedmetadata']) video.addEventListener(event, show);
const press = () => { if (video.paused) play(); else { rest(true); video.pause(); } };
toggle.addEventListener('click', press);
video.addEventListener('click', press);
show();
// Plays only while it can be seen, and never against the visitor's settings.
new IntersectionObserver(([entry]) => { if (!entry.isIntersecting) video.pause(); else if (!stopped) play(); }, { threshold: 0.15 }).observe(video);

const links = new Map([...document.querySelectorAll('.rail a')].map(item => [item.hash.slice(1), item]));
const mark = id => links.forEach((item, key) => {
  if (key === id && !item.hasAttribute('aria-current') && item.parentElement.scrollWidth > item.parentElement.clientWidth) item.parentElement.scrollTo({ left: item.offsetLeft - 40 });
  key === id ? item.setAttribute('aria-current', 'true') : item.removeAttribute('aria-current');
});
const sections = new IntersectionObserver(entries => entries.forEach(entry => { if (entry.isIntersecting) mark(entry.target.id); }), { rootMargin: '-45% 0px -54% 0px' });
document.querySelectorAll('main > section').forEach(section => sections.observe(section));

// The packages that the page can choose by itself.
const packages = {
  '_x64-setup.exe': ['Windows', 'Setup for 64-bit Windows'], '_x86-setup.exe': ['Windows', 'Setup for 32-bit Windows'], '_arm64-setup.exe': ['Windows', 'Setup for Windows on ARM'],
  '_amd64.AppImage': ['Linux', 'AppImage for 64-bit Linux'], '_aarch64.AppImage': ['Linux', 'AppImage for ARM64 Linux'],
  '_aarch64.dmg': ['macOS', 'For Apple Silicon, M1 and newer'], '_x64.dmg': ['macOS', 'For Macs with an Intel processor']
};
// Returns the package for this computer and, if the browser hides the processor, a second one.
async function choose() {
  const { userAgent: agent, userAgentData: hints, platform, maxTouchPoints } = navigator;
  // An iPad calls itself a Mac.
  if (/Android|iPhone|iPad|Mobile/.test(agent) || (platform === 'MacIntel' && maxTouchPoints > 1)) return [];
  const { architecture, bitness, wow64 } = await hints?.getHighEntropyValues(['architecture', 'bitness', 'wow64']).catch(() => {}) ?? {};
  const system = hints?.platform || platform;
  const arm = architecture ? architecture === 'arm' : /aarch64|arm64/i.test(platform + agent);
  if (/^win/i.test(system)) {
    // A 32-bit browser on 64-bit Windows says so.
    const small = bitness ? bitness === '32' && !wow64 : !/Win64|WOW64|x64/i.test(agent);
    return [arm ? '_arm64-setup.exe' : small ? '_x86-setup.exe' : '_x64-setup.exe'];
  }
  if (/^mac/i.test(system)) return architecture ? [arm ? '_aarch64.dmg' : '_x64.dmg'] : ['_aarch64.dmg', '_x64.dmg'];
  if (/^linux/i.test(system)) return [arm ? '_aarch64.AppImage' : '_amd64.AppImage'];
  return [];
}
const newest = () => fetch(releases).then(answer => answer.ok ? answer.json() : undefined).catch(() => {});
const link = asset => document.querySelector(`[data-asset="${asset}"]`);

choose().then(([own, other]) => {
  if (!own) return;
  const [system, text] = packages[own];
  document.querySelectorAll('[data-get]').forEach(button => { button.textContent = 'Download for ' + system; button.dataset.get = own; button.href = link(own).href; });
  document.querySelectorAll('.fits').forEach(line => {
    line.textContent = text + '.';
    if (other) {
      const second = document.createElement('a');
      second.textContent = 'Older Mac with Intel?';
      second.dataset.get = other;
      second.href = link(other).href;
      line.append(' ', second);
    }
    line.hidden = false;
  });
  document.querySelector('.own').hidden = false;
  link(own).closest('li').classList.add('is-own');
}).then(newest).then(release => {
  if (!release) return; // The links keep pointing at the release page.
  document.querySelectorAll('[data-asset]').forEach(entry => {
    const found = release.assets.find(item => item.name.endsWith(entry.dataset.asset));
    if (!found) return;
    entry.href = found.browser_download_url;
    entry.after(` (${Math.round(found.size / 1e6)} MB)`);
    document.querySelectorAll(`[data-get="${entry.dataset.asset}"]`).forEach(button => { button.href = entry.href; });
  });
  document.querySelector('.release').prepend(`Version ${release.tag_name.replace(/^v/, '')}. `);
});
