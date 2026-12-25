import './base.css';
import './docs.css';

const menu = document.querySelector('.menu');
const small = matchMedia('(max-width: 800px)');
const fold = () => { menu.open = !small.matches; };
small.addEventListener('change', fold);
fold();

for (const block of document.querySelectorAll('.block')) {
  const pre = block.querySelector('pre'), button = document.createElement('button');
  button.type = 'button';
  button.textContent = 'Copy';
  button.setAttribute('aria-live', 'polite');
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      button.textContent = 'Copied';
    } catch {
      getSelection().selectAllChildren(pre); // no clipboard access: leave it selected
      button.textContent = 'Selected';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1800);
  });
  block.classList.add('copy');
  block.append(button);
}

// Mark the section being read.
const links = [...document.querySelectorAll('.toc a')];
const heads = links.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1))));
const mark = () => {
  let now = heads.findLastIndex((h) => h.getBoundingClientRect().top < 140);
  if (innerHeight + scrollY > document.documentElement.scrollHeight - 4) now = heads.length - 1;
  links.forEach((a, i) => a.classList.toggle('now', i === now));
};
if (links.length) { addEventListener('scroll', mark, { passive: true }); mark(); }
