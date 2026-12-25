export function init({ gsap, root, mm }) {
  const $ = (s) => root.querySelector(s);
  const video = $('video'), bar = $('.bar'), button = $('.bar button'), label = $('.bar button span'), progress = $('.track span');
  let stopped = false; // the reader pressed pause: never start again behind their back
  let own = false;     // the next pause comes from scrolling, not from the reader

  bar.hidden = false;
  video.muted = true;
  $('source').addEventListener('error', () => { bar.hidden = true; }); // nothing to play
  const play = () => video.play().catch(() => {});
  const show = () => {
    bar.classList.toggle('playing', !video.paused);
    label.textContent = video.paused ? 'Play' : 'Pause';
  };
  button.addEventListener('click', () => (video.paused ? play() : video.pause()));
  video.addEventListener('play', () => { stopped = false; show(); });
  video.addEventListener('pause', () => { if (!own) stopped = true; own = false; show(); });
  // Once somebody reaches for the picture, they get the browser's own controls: seeking, captions, full screen.
  for (const type of ['pointerdown', 'focus']) video.addEventListener(type, () => { video.controls = true; });

  // Out of sight it always pauses; in sight it starts by itself only where motion is welcome.
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  new IntersectionObserver(([entry]) => {
    if (entry.intersectionRatio < .5) { if (!video.paused) { own = true; video.pause(); } }
    else if (video.paused && !stopped && !calm.matches) play();
  }, { threshold: [0, .5] }).observe(video);

  mm.add('(prefers-reduced-motion: no-preference)', () => {
    video.controls = false;
    video.tabIndex = 0;
    const tick = () => { if (video.duration) gsap.set(progress, { scaleX: video.currentTime / video.duration }); };
    const near = new IntersectionObserver(([entry]) => gsap.ticker[entry.isIntersecting ? 'add' : 'remove'](tick));
    near.observe(video);
    gsap.fromTo($('.frame'), { scale: innerWidth < 600 ? .84 : .66 }, {
      scale: 1, ease: 'none', transformOrigin: '50% 0%',
      scrollTrigger: { trigger: $('.frame'), start: 'top bottom', end: 'center 55%', scrub: true, invalidateOnRefresh: true },
    });
    return () => { near.disconnect(); gsap.ticker.remove(tick); video.controls = true; };
  });

  mm.add('(prefers-reduced-motion: reduce)', () => {
    const update = () => { if (video.duration) progress.style.transform = `scaleX(${video.currentTime / video.duration})`; };
    video.addEventListener('timeupdate', update);
    return () => video.removeEventListener('timeupdate', update);
  });
}
