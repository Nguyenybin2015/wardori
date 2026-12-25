export function init({ root }) {
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  let last = scrollY;
  const update = () => {
    const y = scrollY;
    root.classList.toggle('at-top', y < 24);
    if (Math.abs(y - last) < 6) return;
    root.classList.toggle('away', !still.matches && y > last && y > innerHeight * .6);
    last = y;
  };
  addEventListener('scroll', update, { passive: true });
  update();
}
