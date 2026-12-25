export function init({ gsap, ScrollTrigger, root, mm }) {
  const rows = [...root.querySelectorAll('.rows li')];
  const light = (row) => rows.forEach((r) => r.classList.toggle('is-on', r === row));

  let current = null; // the row at the reading line
  let pointed = false; // a mouse on the list wins over the scroll position
  rows.forEach((row) => row.addEventListener('pointerenter', (event) => {
    if (event.pointerType !== 'mouse') return;
    pointed = true;
    light(row);
  }));
  root.querySelector('.rows').addEventListener('pointerleave', () => { pointed = false; light(current); });

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    rows.forEach((row) => {
      // One row is lit at a time: the one that crosses the reading line of the viewport.
      ScrollTrigger.create({
        trigger: row, start: 'top 58%', end: 'bottom 58%',
        onToggle: ({ isActive }) => { if (isActive) { current = row; if (!pointed) light(row); } },
      });
      gsap.fromTo(row.querySelector('h3'), { x: () => -.22 * innerWidth }, {
        x: 0, ease: 'power1.out',
        scrollTrigger: { trigger: row, start: 'top 105%', end: 'top 58%', scrub: .4, invalidateOnRefresh: true },
      });
    });
    return () => { current = null; light(null); };
  });
}
