const STEPS = [525, 675, 816, 866, 966];

export function init({ gsap, root, mm }) {
  const stage = root.querySelector('.stage');
  const number = root.querySelector('.number');
  const bars = root.querySelectorAll('.track i');
  const reasons = root.querySelectorAll('.reasons li');
  const first = root.querySelector('.first');

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    if (stage.offsetHeight > innerHeight + 2) return; // too short to pin: keep the finished scene

    const score = { value: 0 };
    const tl = gsap.timeline({
      defaults: { ease: 'none' },
      onUpdate: () => { number.textContent = Math.round(score.value); },
      scrollTrigger: { trigger: root, start: 'top top', end: () => `+=${innerHeight * 1.8}`, pin: true, scrub: .4, invalidateOnRefresh: true, refreshPriority: 1 },
    });
    STEPS.forEach((total, i) => {
      const at = i * 1.5;
      const from = STEPS[i - 1] ?? 0;
      tl.fromTo(score, { value: from }, { value: total, duration: .9, ease: 'power2.out', immediateRender: false }, at)
        .fromTo(bars[i], { scaleX: 0 }, { scaleX: 1, duration: .9, ease: 'power2.out' }, at)
        .fromTo(reasons[i], { opacity: 0, y: -14 }, { opacity: 1, y: 0, duration: .35 }, at + .1);
    });
    // The verdict comes from the right on wide screens, from below on narrow ones.
    const wide = () => innerWidth >= 1000;
    tl.fromTo(first, { x: () => (wide() ? innerWidth : 0), y: () => (wide() ? 0 : first.offsetHeight + 80) }, { x: 0, y: 0, duration: 1.3, ease: 'power3.out' }, 7.3)
      .to({}, { duration: 1 }, 8.6);
    number.textContent = 0;
    // The command waits off screen until the end of the scene: go there when the keyboard reaches it.
    const reveal = () => setTimeout(() => scrollTo(0, tl.scrollTrigger.end)); // after the browser has scrolled to it
    first.addEventListener('focusin', reveal);

    return () => { number.textContent = 966; first.removeEventListener('focusin', reveal); };
  });
}
