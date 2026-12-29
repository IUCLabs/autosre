// Loaded synchronously in <head> so data-bs-theme is set before the first paint.
(() => {
  'use strict';
  const key = 'autosre-theme';
  const modes = ['light', 'dark', 'auto'];
  const dark = window.matchMedia('(prefers-color-scheme: dark)');
  const root = document.documentElement;

  const stored = () => {
    try {
      const mode = localStorage.getItem(key);
      return modes.includes(mode) ? mode : 'auto';
    } catch {
      return 'auto';
    }
  };

  const save = mode => {
    try {
      if (mode === 'auto') {
        localStorage.removeItem(key);
      } else {
        localStorage.setItem(key, mode);
      }
    } catch {
      // storage refused: the choice lasts for this page only
    }
  };

  const apply = mode => {
    root.setAttribute('data-bs-theme', mode === 'auto' ? (dark.matches ? 'dark' : 'light') : mode);
  };

  const show = mode => {
    for (const button of document.querySelectorAll('[data-theme-value]')) {
      const on = button.dataset.themeValue === mode;
      button.classList.toggle('active', on);
      button.setAttribute('aria-pressed', String(on));
    }
  };

  let current = stored();
  apply(current);

  const choose = mode => {
    current = mode;
    apply(mode);
    show(mode);
  };

  dark.addEventListener('change', () => {
    if (current === 'auto') {
      apply('auto');
    }
  });

  window.addEventListener('storage', event => {
    if (event.key === key || event.key === null) {
      choose(stored());
    }
  });

  window.addEventListener('pageshow', event => {
    if (event.persisted) {
      choose(stored());
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    show(current);
    for (const button of document.querySelectorAll('[data-theme-value]')) {
      button.addEventListener('click', () => {
        const mode = button.dataset.themeValue;
        if (modes.includes(mode)) {
          save(mode);
          choose(mode);
        }
      });
    }
    for (const toggle of document.querySelectorAll('.theme-toggle[hidden]')) {
      toggle.hidden = false;
    }
  });
})();
