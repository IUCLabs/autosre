if (window.bootstrap) {
  document.documentElement.classList.add("js");
  if (location.hash === "#sidebar") history.replaceState(history.state, "", location.pathname + location.search);
}
