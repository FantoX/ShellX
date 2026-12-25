// The wall of servers behind the headline. The ones nearest to the mouse plug a
// cable into the window below. It is decoration: the page is complete without it.
{
  const main = document.querySelector('main');
  const field = main.querySelector('.field');
  const film = main.querySelector('.film');
  const canvas = document.createElement('canvas');
  const pen = canvas.getContext('2d');
  const wall = document.createElement('canvas');
  canvas.className = 'servers';
  canvas.setAttribute('aria-hidden', 'true');
  main.prepend(canvas);

  // Name and load. One of them needs attention.
  const names = [['web-01', .46], ['db-primary', .94], ['staging-web', .22], ['web-02', .39], ['build-runner', .71], ['cache-01', .3], ['backup', .12], ['api-02', .55]];
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const high = 30, stepX = 14, stepY = 11, joints = 14, tick = 1000 / 60;
  let width, height, edge, wide, units = [], servers = [], cables = [];
  let mouse, seen = 0, clock = 0, turn = 0, last = 0, late = 0, frame = 0, visible = true, paused = false;

  const mix = (from, to, part) => from + (to - from) * part;
  const box = (g, u) => { g.beginPath(); g.roundRect(u.x + .5, u.y + .5, wide - 1, high - 1, 5); };
  const light = (g, x, y, colour) => { g.fillStyle = colour; g.beginPath(); g.arc(x, y, 2.5, 0, 7); g.fill(); };

  function build() {
    const area = main.getBoundingClientRect(), free = field.getBoundingClientRect();
    const left = free.left - area.left, top = free.top - area.top, sharp = Math.min(devicePixelRatio || 1, 2);
    width = main.clientWidth;
    edge = Math.round(film.getBoundingClientRect().top - area.top);
    height = edge + 24;
    for (const sheet of [canvas, wall]) { sheet.width = Math.round(width * sharp); sheet.height = Math.round(height * sharp); }
    canvas.style.height = height + 'px';
    pen.setTransform(sharp, 0, 0, sharp, 0, 0);

    const columns = Math.max(2, Math.floor((free.width + stepX) / 164));
    wide = Math.min(168, (free.width + stepX) / columns - stepX);
    const base = top + free.height - high, rows = Math.max(1, Math.floor((free.height + stepY) / (high + stepY)));
    units = [];
    for (let row = 0; base - row * (high + stepY) > -high; row++) {
      for (let column = -Math.ceil(left / (wide + stepX)); left + column * (wide + stepX) < width; column++) {
        const x = left + column * (wide + stepX), y = base - row * (high + stepY);
        // Behind the words the wall stays in the dark.
        const words = Math.max(left - 40 - x - wide, top - 20 - y - high) > -wide / 2 ? .26 : 1;
        units.push({ x, y, row, column, dim: words, glow: 0 });
      }
    }
    const count = Math.min(names.length, Math.max(3, Math.round(columns * rows / 3)));
    servers = names.slice(0, count).map(([name, load], i) => {
      const row = rows - 1 - Math.floor(i * rows / count), column = [1, 2, 0, 3][i % 4] % columns;
      const unit = units.find(u => u.row === row && u.column === column);
      return Object.assign(unit, { name, load, on: 0, port: { x: unit.x + wide - 12, y: unit.y + high }, socket: { x: 0, y: edge } });
    });
    // Sockets in the order of the servers, so that few cables cross.
    [...servers].sort((a, b) => a.x - b.x || b.y - a.y).forEach((server, i) => { server.socket.x = left + (i + .5) * free.width / count; });

    const g = wall.getContext('2d');
    g.setTransform(sharp, 0, 0, sharp, 0, 0);
    for (const unit of units) {
      box(g, unit); g.strokeStyle = `rgb(255 255 255 / ${.06 * unit.dim})`; g.stroke();
      if (!unit.name) light(g, unit.x + 13, unit.y + high / 2, `rgb(255 255 255 / ${.09 * unit.dim})`);
    }
    cables = [];
    turn = 0;
    clock = 1;
    for (let i = 0; i < Math.min(3, count); i++) plug(servers[turn++]);
    if (still.matches) { for (let i = 0; i < 170; i++) step(); }
    draw();
  }

  function plug(server) {
    // As long as a soft S from the socket straight up to the port straight down.
    const across = server.port.x - server.socket.x, up = edge - server.port.y;
    let long = 0;
    for (let i = 1, x = 0, y = 0; i <= 24; i++) {
      const t = i / 24, s = t * t * (3 - 2 * t), nx = across * s, ny = up * (1.5 * t * (1 - t) + t ** 3);
      long += Math.hypot(nx - x, ny - y); x = nx; y = ny;
    }
    server.cable = { server, age: 0, fade: 1, part: long * 1.004 / (joints - 1), packets: [], next: 8,
      at: Array.from({ length: joints }, (_, i) => ({ x: server.socket.x, y: edge + i, px: server.socket.x, py: edge + i })) };
    cables.push(server.cable);
  }
  const unplug = server => { server.cable.loose = true; server.cable = undefined; };

  // With a mouse the nearest servers are connected, without one they take turns.
  function choose() {
    const open = servers.filter(server => server.cable);
    if (mouse) {
      const far = server => Math.hypot(server.x + wide / 2 - mouse.x, server.y + high / 2 - mouse.y) - (server.cable ? 40 : 0);
      const near = [...servers].sort((a, b) => far(a) - far(b)).slice(0, 3);
      const wanted = near.find(server => !server.cable);
      if (wanted) plug(wanted);
      const extra = open.find(server => !near.includes(server));
      if (extra) unplug(extra);
    } else if (clock % 180 === 0 && servers.length > 3) {
      while (servers[turn % servers.length].cable) turn++;
      plug(servers[turn++ % servers.length]);
      if (open.length > 2) unplug(open.sort((a, b) => b.cable.age - a.cable.age)[0]);
    }
  }

  function step() {
    clock++;
    if (clock % 9 === 0) choose();
    for (const unit of units) {
      const near = mouse ? Math.max(0, 1 - Math.hypot(unit.x + wide / 2 - mouse.x, (unit.y + high / 2 - mouse.y) * 1.3) / 260) : 0;
      unit.glow += (near * unit.dim - unit.glow) * (near > unit.glow ? .16 : .035);
    }
    for (const cable of cables) {
      const { at, server, part } = cable, end = at[joints - 1];
      cable.age++;
      at.forEach((p, i) => {
        const vx = (p.x - p.px) * .97, vy = (p.y - p.py) * .97;
        p.px = p.x; p.py = p.y;
        p.x += vx; p.y += vy + .1;
        if (!mouse || !i) return;
        const dx = p.x - mouse.x, dy = p.y - mouse.y, away = Math.hypot(dx, dy) || 1;
        if (away < 44) { p.x += dx / away * (44 - away) * .14; p.y += dy / away * (44 - away) * .06; }
      });
      const way = Math.min(1, cable.age / 34), ease = 1 - (1 - way) ** 3;
      for (let round = 0; round < 7; round++) {
        at[0].x = at[1].x = server.socket.x; at[0].y = edge; at[1].y = edge - part;
        if (!cable.loose) {
          end.x = mix(server.socket.x, server.port.x, ease); end.y = mix(edge, server.port.y, ease);
          if (way === 1) { at[joints - 2].x = end.x; at[joints - 2].y = end.y + part; }
        }
        for (let i = 1; i < joints; i++) {
          const a = at[i - 1], b = at[i], dx = b.x - a.x, dy = b.y - a.y, long = Math.hypot(dx, dy) || 1, pull = (long - part) / long / 2;
          a.x += dx * pull; a.y += dy * pull; b.x -= dx * pull; b.y -= dy * pull;
        }
      }
      if (cable.loose) cable.fade -= .025;
      else if (way === 1 && --cable.next < 0) {
        const typed = Math.random() < .25;
        cable.next = 14 + Math.random() * 44;
        cable.packets.push({ typed, way: 0, long: typed ? 7 : 10 + Math.random() * 20, colour: typed ? '#ebeced' : Math.random() < .3 ? '#6fd08c' : '#a9c3f2' });
      }
      for (const packet of cable.packets) packet.way += 2.6;
      cable.packets = cable.packets.filter(packet => packet.way - packet.long < part * (joints - 1));
    }
    cables = cables.filter(cable => cable.fade > 0);
    for (const server of servers) server.on += ((server.cable?.age > 30 ? 1 : 0) - server.on) * .12;
  }

  const spot = ({ at, part }, way) => {
    const i = Math.max(0, Math.min(joints - 1.001, way / part)), a = at[i | 0], b = at[(i | 0) + 1];
    return [mix(a.x, b.x, i % 1), mix(a.y, b.y, i % 1)];
  };

  function draw() {
    pen.clearRect(0, 0, width, height);
    pen.drawImage(wall, 0, 0, width, height);
    pen.lineWidth = 1;
    for (const unit of units) {
      if (unit.name || unit.glow < .01) continue;
      box(pen, unit);
      pen.fillStyle = `rgb(169 195 242 / ${.07 * unit.glow})`; pen.fill();
      pen.strokeStyle = `rgb(169 195 242 / ${.5 * unit.glow})`; pen.stroke();
      light(pen, unit.x + 13, unit.y + high / 2, `rgb(169 195 242 / ${.75 * unit.glow})`);
    }
    pen.font = '12.5px ui-monospace, "Cascadia Mono", Consolas, Menlo, monospace';
    pen.textBaseline = 'middle';
    for (const { x, y, name, load, on, glow } of servers) {
      const middle = y + high / 2, lit = Math.max(on, glow * .6), hot = load > .9;
      box(pen, { x, y });
      pen.fillStyle = '#202124'; pen.fill();
      pen.strokeStyle = `rgb(${hot ? '255 129 118' : '169 195 242'} / ${mix(.16, .55, lit)})`; pen.stroke();
      light(pen, x + 13, middle, '#5a5e66');
      if (on > .01) { pen.globalAlpha = on; light(pen, x + 13, middle, hot ? '#ff8176' : '#6fd08c'); pen.globalAlpha = 1; }
      pen.fillStyle = `rgb(235 236 237 / ${mix(.5, 1, lit)})`;
      pen.fillText(name, x + 24, middle + 1);
      const room = wide - 24 - 12.5 * .55 * 12 - 22;
      if (room > 14) {
        pen.fillStyle = '#323438'; pen.fillRect(x + wide - 12 - room, middle - 1.5, room, 3);
        pen.fillStyle = hot ? '#ff8176' : '#a9c3f2'; pen.fillRect(x + wide - 12 - room, middle - 1.5, room * load * on, 3);
      }
    }
    pen.lineCap = pen.lineJoin = 'round';
    for (const cable of cables) {
      const { at, server } = cable, end = at[joints - 1];
      pen.globalAlpha = Math.max(0, cable.fade);
      pen.beginPath(); pen.moveTo(at[0].x, at[0].y);
      for (let i = 1; i < joints - 1; i++) pen.quadraticCurveTo(at[i].x, at[i].y, (at[i].x + at[i + 1].x) / 2, (at[i].y + at[i + 1].y) / 2);
      pen.lineTo(end.x, end.y);
      pen.lineWidth = 5; pen.strokeStyle = '#17181a'; pen.stroke();
      pen.lineWidth = 2.5; pen.strokeStyle = '#4a5f8a'; pen.stroke();
      const whole = cable.part * (joints - 1);
      for (const { typed, way, long, colour } of cable.packets) {
        // Output runs down into the window, typed commands run up.
        const from = Math.max(0, way - long), to = Math.min(whole, way), turned = where => typed ? where : whole - where;
        if (to <= from) continue;
        pen.beginPath(); pen.moveTo(...spot(cable, turned(from)));
        for (let i = 1; i < 5; i++) pen.lineTo(...spot(cable, turned(mix(from, to, i / 4))));
        pen.strokeStyle = colour; pen.stroke();
      }
      pen.fillStyle = '#8ea6d6';
      pen.beginPath(); pen.roundRect(server.socket.x - 5, edge - 9, 10, 12, 2); pen.roundRect(end.x - 4, end.y - 3, 8, 8, 2); pen.fill();
      pen.globalAlpha = 1;
    }
  }

  function loop(now) {
    frame = requestAnimationFrame(loop);
    late = Math.min(late + now - last, 5 * tick);
    last = now;
    if (late < tick) return;
    if (mouse && now - seen > 9000) mouse = undefined;
    for (; late >= tick; late -= tick) step();
    draw();
  }
  function run() {
    const go = visible && !paused && !still.matches && !document.hidden;
    if (go && !frame) { last = performance.now(); frame = requestAnimationFrame(loop); }
    if (!go && frame) { cancelAnimationFrame(frame); frame = 0; }
  }

  const follow = event => {
    const area = canvas.getBoundingClientRect(), x = event.clientX - area.left, y = event.clientY - area.top;
    seen = performance.now();
    mouse = x > 0 && y > 0 && x < width && y < height ? { x, y } : undefined;
  };
  addEventListener('pointermove', follow, { passive: true });
  addEventListener('pointerdown', follow, { passive: true });
  document.documentElement.addEventListener('pointerleave', () => { mouse = undefined; });
  document.addEventListener('visibilitychange', run);
  document.addEventListener('rest', event => { paused = event.detail; run(); });
  still.addEventListener('change', () => { build(); run(); });
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; run(); }).observe(canvas);
  new ResizeObserver(() => { if (main.clientWidth !== width || Math.round(film.getBoundingClientRect().top - main.getBoundingClientRect().top) !== edge) build(); }).observe(main.querySelector('.hero'));
  build();
  run();
}
