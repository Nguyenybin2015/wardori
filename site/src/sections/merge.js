// Where each report hangs before it is matched: centre across the stage, centre down the free
// space below the heading, scale, tilt. The first two are the pair the scene is about.
const WIDE = [
  [.47, .26, 1.28, -6], [.56, .70, 1.28, 4],
  [.10, .22, .8, 11], [.86, .84, .86, -9],
  [.92, .22, .7, 8], [.04, .53, .95, -12], [.18, .89, .72, 7], [.97, .51, .62, -6],
];
const NARROW = [
  [.47, .29, .96, -6], [.53, .57, .96, 5],
  [.12, .13, .66, 11], [.88, .79, .7, -9],
  [.88, .16, .6, 8], [.06, .43, .7, -12], [.2, .86, .66, 7], [.95, .43, .56, -6],
];

export function init({ gsap, ScrollTrigger, root, mm }) {
  const stage = root.querySelector('.stage');
  const rows = [...root.querySelectorAll('.list > li')];

  mm.add({ wide: '(min-width: 1000px)', narrow: '(max-width: 999px)', move: '(prefers-reduced-motion: no-preference)' }, ({ conditions }) => {
    // On a very short screen the list does not fit: show the finished scene, do not pin it.
    if (!conditions.move || stage.offsetHeight > innerHeight + 2) return;
    const spots = conditions.wide ? WIDE : NARROW;

    const slips = rows.flatMap((row, r) => [...row.querySelectorAll('.id')].map((id, k) => {
      const el = document.createElement('div');
      el.className = `paper slip ${r ? 'far' : 'star'}`;
      el.setAttribute('aria-hidden', 'true');
      el.append(row.querySelector('b').cloneNode(true), id.cloneNode(true));
      stage.append(el);
      return { el, row, r, k };
    }));
    slips.forEach((slip, i) => { slip.spot = spots[i]; });
    const says = ['Two reports, one problem', 'One finding, both names'].map((text) => {
      const el = document.createElement('div');
      el.className = 'say';
      el.setAttribute('aria-hidden', 'true');
      el.textContent = text;
      stage.append(el);
      return el;
    });

    const W = () => stage.offsetWidth, H = () => stage.offsetHeight;
    const copy = root.querySelector('.copy');
    const down = (share) => { const top = copy.offsetTop + copy.offsetHeight; return top + share * (H() - top); };
    const home = (row) => {
      let x = 0, y = 0;
      for (let e = row; e !== stage; e = e.offsetParent) { x += e.offsetLeft; y += e.offsetTop; }
      return { x, y };
    };
    const line = (s) => s.el.querySelector('.id').offsetHeight;
    const width = () => rows[0].offsetWidth;
    const hangX = (s) => s.spot[0] * W() - rows[0].offsetWidth / 2;
    const hangY = (s) => down(s.spot[1]) - s.el.offsetHeight / 2;
    const [a, b] = slips;
    const big = a.spot[2];
    // The place on the ward line where the pair becomes one: the top left corner of the
    // enlarged finding, turned into x and y for an element that scales around its centre.
    const meet = (el) => ({
      x: (a.spot[0] + b.spot[0]) / 2 * W() - rows[0].offsetWidth / 2,
      y: down((a.spot[1] + b.spot[1]) / 2) - rows[0].offsetHeight * big / 2 + el.offsetHeight * (big - 1) / 2,
    });
    const ward = root.querySelector('.ward');

    // While the section comes into view, the line is cut and the noise blows in from the left.
    const arrive = gsap.timeline({
      defaults: { ease: 'none' },
      scrollTrigger: { trigger: root, start: 'top 60%', end: () => `+=${innerHeight * .85}`, scrub: .5, invalidateOnRefresh: true, refreshPriority: 2 },
    });
    arrive.fromTo(ward, { clipPath: 'inset(0% 100% 0% 0%)' }, { clipPath: 'inset(0% 0% 0% 0%)', duration: 1.5 }, 0);
    slips.slice(2).forEach((s, i) => {
      arrive.fromTo(s.el,
        { x: () => hangX(s) - 1.15 * W(), y: () => hangY(s) + (i % 2 ? 90 : -70), rotation: s.spot[3] * 2.6, scale: s.spot[2] },
        { x: () => hangX(s), y: () => hangY(s), rotation: s.spot[3], duration: 1.6, ease: 'power2.out' }, i * .16);
    });

    const tl = gsap.timeline({
      defaults: { ease: 'none' },
      scrollTrigger: { trigger: root, start: 'top top', end: () => `+=${innerHeight * 1.8}`, pin: true, scrub: .5, invalidateOnRefresh: true, refreshPriority: 2 },
    });
    tl.set(slips.map((s) => s.el), { width }, 0)
      .fromTo(rows, { opacity: 0 }, { opacity: 0, duration: .01 }, 0)
      .fromTo(root.querySelector('.tally'), { opacity: 0 }, { opacity: 1, duration: .5 }, 9.3);

    // On wide screens the line stands in the middle of the stream and gives way to the list.
    if (conditions.wide) {
      tl.fromTo(ward, { x: () => .25 * W(), scale: 1.14, transformOrigin: '0% 100%' }, { x: 0, scale: 1, duration: 2.6, ease: 'power2.inOut' }, 5.6);
    } else {
      // On narrow screens the settled list lies over the line and covers it.
      const list = root.querySelector('.list');
      tl.fromTo(ward, { y: 0 }, { y: () => home(list).y + list.offsetHeight - H() + parseFloat(getComputedStyle(ward).bottom) - 12, duration: 3, ease: 'power1.inOut' }, 6.6);
    }

    [a, b].forEach((s, i) => {
      tl.fromTo(s.el,
        { x: () => hangX(s) - 1.25 * W(), y: () => hangY(s) + (i ? 80 : -60), rotation: s.spot[3] * 2.4, scale: big },
        { x: () => hangX(s), y: () => hangY(s), rotation: s.spot[3], duration: 2, ease: 'power2.out' }, .2 + i * .6);
    });

    // The pair slides over each other until both papers are one.
    const join = { rotation: 0, duration: 1.3, ease: 'power2.inOut' };
    // The first label hangs between the two papers and disappears under them as they close.
    tl.set(says[0], { x: () => (a.spot[0] + b.spot[0]) / 2 * W() - says[0].offsetWidth / 2, y: () => down((a.spot[1] + b.spot[1]) / 2) - says[0].offsetHeight / 2 }, 0)
      .set(says[1], { x: () => meet(rows[0]).x - rows[0].offsetWidth * (big - 1) / 2, y: () => meet(a.el).y - a.el.offsetHeight * (big - 1) / 2 - 52 }, 0)
      .fromTo(says[0], { autoAlpha: 0 }, { autoAlpha: 1, duration: .25 }, 3)
      .to(a.el, { x: () => meet(a.el).x, y: () => meet(a.el).y, ...join }, 3.9)
      .to(b.el, { x: () => meet(b.el).x, y: () => meet(b.el).y + line(b) * big, ...join }, 3.9)
      .to(says[0], { autoAlpha: 0, duration: .1 }, 4.95)
      .fromTo(says[1], { autoAlpha: 0 }, { autoAlpha: 1, duration: .1 }, 5.15)
      .to(rows[0], { opacity: 1, duration: .12 }, 5.15)
      .to([a.el, b.el], { autoAlpha: 0, duration: .01 }, 5.28)
      .to(says[1], { autoAlpha: 0, duration: .2 }, 6.3)
      .set(rows[0], { zIndex: 3, position: 'relative' }, 0)
      .fromTo(rows[0],
        { x: () => meet(rows[0]).x - home(rows[0]).x, y: () => meet(rows[0]).y - home(rows[0]).y, scale: big },
        { x: 0, y: 0, scale: 1, duration: 1.5, ease: 'power2.inOut' }, 6.4);

    // Trim the lower edge of the upper paper, so the second name is in full view when they meet.
    tl.fromTo(a.el, { clipPath: 'inset(0px 0px 0px 0px)' }, { clipPath: () => `inset(0px 0px ${parseFloat(getComputedStyle(a.el).paddingBottom)}px 0px)`, duration: .4 }, 4.6);

    // The rest crosses the line and lands in order.
    slips.slice(2).forEach((s) => {
      const at = 6.7 + s.r * .32;
      tl.fromTo(s.el,
        { x: () => hangX(s), y: () => hangY(s), rotation: s.spot[3], scale: s.spot[2] },
        { x: () => home(s.row).x, y: () => home(s.row).y + s.k * line(s), rotation: 0, scale: 1, duration: 1.3, ease: 'power2.inOut', immediateRender: false }, at)
        .to(s.row, { opacity: 1, duration: .2 }, at + 1.2)
        .to(s.el, { autoAlpha: 0, duration: .01 }, at + 1.42);
    });
    tl.to({}, { duration: .8 }, 9.8);

    // The pinned scenes measure first, in page order, also when a new width rebuilds this one.
    ScrollTrigger.sort();

    return () => { slips.forEach((s) => s.el.remove()); says.forEach((el) => el.remove()); };
  });
}
