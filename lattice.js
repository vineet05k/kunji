// Draws the point lattice behind dark sections. Settles after a few seconds and respects reduced motion.
for (const c of document.querySelectorAll('canvas[data-lattice]')) {
  const x = c.getContext('2d'), still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const start = performance.now(), N = 64, M = 34, KEY = [36, 6];
  let w, h, frame = 0;
  function point(i, j, t) {                       // a skewed grid on a gently waving plane, seen in perspective
    const z = 1.9 + j * .34, u = (i - N / 2) * .36 + (j - 8) * .13, f = Math.min(w * .62, 820);
    const lift = .3 * Math.sin(i * .27 + t) * Math.cos(j * .31 - t * .6);
    return [w * (w < 700 ? .5 : .7) + f * u / z, h * .1 + f * (1.02 - lift) / z * .86, z];
  }
  function draw(now) {
    const p = still ? 1 : Math.min((now - start) / 7000, 1), t = 1.1 + (1 - Math.pow(1 - p, 3)) * 2.4;
    x.clearRect(0, 0, w, h); x.lineWidth = 1;
    for (let j = M - 1; j >= 0; j--) {
      const row = []; for (let i = 0; i < N; i++) row.push(point(i, j, t));
      const a = Math.max(0, 1 - j / M);
      x.strokeStyle = `rgba(8,116,79,${.14 + a * .3})`; x.beginPath(); row.forEach((q, i) => i ? x.lineTo(q[0], q[1]) : x.moveTo(q[0], q[1])); x.stroke();
      if (j < M - 1) { x.beginPath(); for (let i = 0; i < N; i++) { const q = point(i, j + 1, t); x.moveTo(row[i][0], row[i][1]); x.lineTo(q[0], q[1]); } x.strokeStyle = `rgba(8,116,79,${.07 + a * .2})`; x.stroke(); }
      x.fillStyle = `rgba(8,116,79,${.4 + a * .6})`;
      for (const q of row) { x.beginPath(); x.arc(q[0], q[1], Math.max(.8, 6.4 / q[2]), 0, 7); x.fill(); }
    }
    const k = point(KEY[0], KEY[1], t), r = 6.4 / k[2] * 2.9, g = x.createRadialGradient(k[0], k[1], 0, k[0], k[1], r * 7);
    g.addColorStop(0, 'rgba(8,116,79,.5)'); g.addColorStop(1, 'rgba(8,116,79,0)');
    x.fillStyle = g; x.beginPath(); x.arc(k[0], k[1], r * 7, 0, 7); x.fill();
    x.fillStyle = '#08744f'; x.beginPath(); x.arc(k[0], k[1], r, 0, 7); x.fill();
    if (p < 1) frame = requestAnimationFrame(draw);
  }
  new ResizeObserver(() => {
    const b = c.getBoundingClientRect(), k = Math.min(devicePixelRatio || 1, 2);
    w = b.width; h = b.height; c.width = w * k; c.height = h * k; x.setTransform(k, 0, 0, k, 0, 0);
    cancelAnimationFrame(frame); draw(performance.now());
  }).observe(c);
}
