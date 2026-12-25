export function init({ gsap, root, mm }) {
  const table = root.querySelector('table');
  const buttons = [...root.querySelectorAll('button[data-who]')];
  const grants = [...table.querySelectorAll('b[data-who]')];

  let land = () => {}; // brings every grant to its cell at once

  root.querySelector('.hint').hidden = false;
  buttons.forEach((button) => button.addEventListener('click', () => {
    land();
    const asked = button.getAttribute('aria-pressed') !== 'true';
    buttons.forEach((other) => other.setAttribute('aria-pressed', String(asked && other === button)));
    table.classList.toggle('asked', asked);
    grants.forEach((grant) => grant.parentElement.classList.toggle('open', asked && grant.dataset.who === button.dataset.who));
  }));

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    // Every grant leaves the person, group or key that holds it and lands on the cell it opens.
    const home = (grant) => buttons.find((button) => button.dataset.who === grant.dataset.who).getBoundingClientRect();
    const cell = (grant) => grant.parentElement.getBoundingClientRect();
    const flight = gsap.timeline({ scrollTrigger: { trigger: table, start: 'top 88%', end: 'center 62%', scrub: 0.6, invalidateOnRefresh: true } });
    buttons.forEach(({ dataset: { who } }, i) => {
      flight.from(grants.filter((grant) => grant.dataset.who === who), {
        x: (_, grant) => home(grant).left - cell(grant).left,
        y: (_, grant) => home(grant).top - cell(grant).top,
        scale: 0.12, opacity: 0, transformOrigin: '0 0', duration: 1, stagger: 0.12, ease: 'power2.inOut',
      }, i * 0.7);
    });

    land = () => { flight.scrollTrigger?.kill(false, true); flight.progress(1); land = () => {}; };

    gsap.fromTo(root.querySelector('.stage img'),
      { rotationX: 42, rotationZ: -7, scale: 0.84, transformOrigin: '50% 100%' },
      { rotationX: 0, rotationZ: 0, scale: 1, ease: 'none', scrollTrigger: { trigger: root.querySelector('.stage'), start: 'top bottom', end: 'center 52%', scrub: 0.5 } });
  });
}
