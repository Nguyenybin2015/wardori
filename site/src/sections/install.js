export function init({ gsap, root, mm }) {
  const command = root.querySelector('#install-command');
  const button = root.querySelector('.copy');
  const status = root.querySelector('.status');
  let reset;

  button.hidden = false;
  button.addEventListener('click', async () => {
    clearTimeout(reset);
    status.textContent = '';
    try {
      await navigator.clipboard.writeText(command.textContent);
      button.textContent = 'Copied';
      status.textContent = 'Install command copied';
    } catch {
      // No clipboard permission, or a page without https: select the text instead.
      getSelection().selectAllChildren(command);
      button.textContent = 'Selected';
      status.textContent = 'Could not copy. The command is selected, copy it with the keyboard.';
    }
    reset = setTimeout(() => { button.textContent = 'Copy'; status.textContent = ''; }, 4000);
  });

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    gsap.from(root.querySelectorAll('.rise > span'), {
      yPercent: 110, duration: 0.9, stagger: 0.1, ease: 'power4.out',
      scrollTrigger: { trigger: root, start: 'top 62%' },
    });
    const line = root.querySelector('.under path');
    gsap.fromTo(line, { strokeDasharray: '1 1', strokeDashoffset: 0.72 }, {
      strokeDashoffset: 0, ease: 'none',
      scrollTrigger: { trigger: root.querySelector('.scan'), start: 'top 90%', end: 'bottom 45%', scrub: 0.5 },
    });
  });
}
