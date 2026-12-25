export function init({ gsap, root, mm }) {
  const run = root.querySelector('.run'), result = root.querySelector('.result');
  const buttons = [...root.querySelectorAll('.switch button')];
  let play = () => {};

  root.querySelector('.switch').hidden = false;
  buttons.forEach((button) => button.addEventListener('click', () => {
    run.dataset.state = button.dataset.state;
    buttons.forEach((other) => other.setAttribute('aria-pressed', String(other === button)));
    play();
  }));

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    const lines = root.querySelectorAll('.lane i'), words = root.querySelectorAll('.lanes em');
    let tl;
    // Plays by itself instead of following the scroll, so nobody meets it half finished.
    play = () => {
      tl?.revert();
      tl = gsap.timeline()
        .from(lines, { scaleX: 0, duration: 1.1, ease: 'power2.inOut', stagger: 0.12 }, 0)
        .from(words, { opacity: 0, duration: 0.25, stagger: 0.12 }, 1);
      if (run.dataset.state === 'fail') {
        tl.from(root.querySelector('.lane s'), { x: '-34%', y: 0, rotation: 0, backgroundColor: '#d3e66a', opacity: 0, duration: 0.55, ease: 'bounce.out' }, 1.2);
      }
      tl.from(result, { clipPath: 'inset(0% 0% 0% 100%)', duration: 0.5, ease: 'power3.inOut' }, 1.5)
        .from(result.querySelectorAll('strong'), { yPercent: 40, opacity: 0, duration: 0.45, ease: 'power3.out' }, 1.75);
      return tl;
    };
    const first = play().pause(0);
    const near = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      near.disconnect();
      if (tl === first) first.play();
    }, { threshold: 0.45 });
    near.observe(run);
    return () => { near.disconnect(); tl.revert(); play = () => {}; };
  });
}
