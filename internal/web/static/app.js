// Loaded without defer in <head>, so the saved theme applies before the first paint.
// Every page works without this file: the carousel falls back to a scrollable row.
(function () {
  "use strict";
  const root = document.documentElement;
  root.classList.add("js");
  const saved = localStorage.getItem("theme");
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;

  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const behavior = reduceMotion ? "auto" : "smooth";

  document.addEventListener("DOMContentLoaded", function () {
    const toggle = document.querySelector("[data-theme-toggle]");
    if (toggle) {
      toggle.hidden = false;
      toggle.addEventListener("click", function () {
        const dark = root.dataset.theme
          ? root.dataset.theme === "dark"
          : matchMedia("(prefers-color-scheme: dark)").matches;
        root.dataset.theme = dark ? "light" : "dark";
        localStorage.setItem("theme", root.dataset.theme);
      });
    }
    document.querySelectorAll("[data-carousel]").forEach(initCarousel);
  });

  // initCarousel shows one finding at a time and marks its line in the file.
  function initCarousel(el) {
    const track = el.querySelector("[data-slides]");
    if (!track) return;
    const slides = Array.from(track.children);
    const prev = el.querySelector("[data-prev]");
    const next = el.querySelector("[data-next]");
    const count = el.querySelector("[data-count]");
    const source = document.querySelector("[data-source]");
    let current = -1;

    prev.hidden = next.hidden = false;
    prev.addEventListener("click", function () { go(current - 1); });
    next.addEventListener("click", function () { go(current + 1); });
    track.addEventListener("keydown", function (e) {
      if (e.key === "ArrowLeft") { e.preventDefault(); go(current - 1); }
      if (e.key === "ArrowRight") { e.preventDefault(); go(current + 1); }
    });

    let pending = false;
    track.addEventListener("scroll", function () {
      if (pending) return;
      pending = true;
      requestAnimationFrame(function () {
        pending = false;
        show(Math.round(track.scrollLeft / track.clientWidth));
      });
    });

    if (source) {
      source.addEventListener("click", function (e) {
        const li = e.target.closest("li.flagged");
        if (!li) return;
        e.preventDefault();
        go(slides.findIndex(function (s) { return "L" + s.dataset.line === li.id; }));
      });
    }
    el.addEventListener("click", function (e) {
      const link = e.target.closest("[data-goto-line]");
      if (!link) return;
      e.preventDefault();
      reveal(link.dataset.gotoLine);
    });

    function go(i) {
      if (i < 0 || i >= slides.length) return;
      track.scrollTo({ left: slides[i].offsetLeft, behavior: behavior });
      show(i);
    }

    function show(i) {
      i = Math.max(0, Math.min(slides.length - 1, i));
      if (i === current) return;
      current = i;
      count.textContent = "Finding " + (i + 1) + " of " + slides.length;
      prev.disabled = i === 0;
      next.disabled = i === slides.length - 1;
      if (!source) return;
      const old = source.querySelector(".current");
      if (old) old.classList.remove("current");
      const line = slides[i].dataset.line;
      if (line !== "0") reveal(line);
    }

    // reveal marks a line and scrolls the file to it, without moving the page.
    function reveal(line) {
      const li = document.getElementById("L" + line);
      if (!li || !source) return;
      const old = source.querySelector(".current");
      if (old) old.classList.remove("current");
      li.classList.add("current");
      source.scrollTo({ top: li.offsetTop - source.clientHeight / 3, behavior: behavior });
    }

    show(0);
  }
})();
