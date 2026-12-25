export function init({ gsap, root, mm }) {
  mm.add('(prefers-reduced-motion: no-preference)', () => {
    gsap.timeline({ scrollTrigger: { trigger: root, start: 'top 85%', end: 'bottom bottom', scrub: 0.5 } })
      .from(root.querySelector('.stone'), { yPercent: 22, ease: 'none', duration: 1 }, 0)
      .fromTo(root.querySelector('.ward'), { clipPath: 'inset(0% 100% 0% 0%)' }, { clipPath: 'inset(0% 0% 0% 0%)', ease: 'none', duration: 0.6 }, 0.35);
  });
}
