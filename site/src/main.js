import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import './base.css';

gsap.registerPlugin(ScrollTrigger);

// Every section is src/sections/<name>.{html,css,js}. The script is optional and
// exports init({ gsap, ScrollTrigger, root, mm }). Sections start in page order,
// because pinned sections shift the start of everything below them.
const order = ['nav', 'hero', 'film', 'merge', 'rank', 'agent', 'autofix', 'coverage', 'honest', 'access', 'install', 'footer'];
import.meta.glob('./sections/*.css', { eager: true });
const scripts = import.meta.glob('./sections/*.js', { eager: true });

for (const name of order) {
  const root = document.querySelector(`[data-section="${name}"]`);
  const init = scripts[`./sections/${name}.js`]?.init;
  if (!root || !init) continue;
  try {
    init({ gsap, ScrollTrigger, root, mm: gsap.matchMedia(root) });
  } catch (error) {
    console.error(`section ${name}`, error); // one broken section must not stop the others
  }
}
document.fonts.ready.then(() => ScrollTrigger.refresh());
addEventListener('load', () => ScrollTrigger.refresh());
