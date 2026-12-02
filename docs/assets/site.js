const outline = document.querySelector(".on-page nav");
const pageSections = Array.from(outline?.querySelectorAll('a[href^="#"]') ?? [], (link) => ({
  link,
  section: document.getElementById(link.hash.slice(1)),
})).filter(({ section }) => section);

if (pageSections.length) {
  const page = document.documentElement;
  const layout = outline.closest(".docs-layout");
  let current;
  let frame;

  function updateSection() {
    frame = undefined;
    const readingLine = (parseFloat(getComputedStyle(page).scrollPaddingTop) || 0) + 1;
    let selected = pageSections[0];
    if (window.scrollY > 0 && window.scrollY + page.clientHeight >= page.scrollHeight - 1) {
      selected = pageSections[pageSections.length - 1];
    } else {
      for (const entry of pageSections) {
        if (entry.section.getBoundingClientRect().top > readingLine) break;
        selected = entry;
      }
    }

    if (selected === current) return;
    current?.link.removeAttribute("aria-current");
    selected.link.setAttribute("aria-current", "location");
    current = selected;
  }

  function scheduleUpdate() {
    if (frame === undefined) frame = requestAnimationFrame(updateSection);
  }

  window.addEventListener("scroll", scheduleUpdate, { passive: true });
  window.addEventListener("resize", scheduleUpdate);
  window.addEventListener("pageshow", scheduleUpdate);
  layout.addEventListener("toggle", scheduleUpdate, true);
  layout.addEventListener("transitionend", scheduleUpdate);
  updateSection();
}

const showcaseControls = document.querySelector(".showcase-controls");
if (showcaseControls) {
  const showcase = showcaseControls.parentElement;
  const buttons = Array.from(showcaseControls.querySelectorAll("button"));
  const panels = buttons.map((button) => document.getElementById(button.getAttribute("aria-controls")));
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const slide = { duration: 340, easing: "ease-out" };
  let current = 0;
  let autoplay = true;
  let timer;
  let animations = [];

  function showExample(index, direction) {
    if (index === current) return;

    const previous = panels[current];
    const next = panels[index];
    for (const animation of animations) animation.cancel();
    animations = [];
    for (const [position, panel] of panels.entries()) {
      const active = position === index;
      panel.hidden = !active;
      panel.setAttribute("aria-hidden", String(!active));
      buttons[position].setAttribute("aria-pressed", String(active));
    }
    current = index;
    showcaseControls.style.setProperty("--active-dot", index);

    if (motion.matches || !next.animate) return;
    previous.hidden = false;
    const outgoing = previous.animate(
      [{ transform: "translateX(0)" }, { transform: `translateX(${-direction * 100}%)` }],
      slide,
    );
    const incoming = next.animate(
      [{ transform: `translateX(${direction * 100}%)` }, { transform: "translateX(0)" }],
      slide,
    );
    animations = [outgoing, incoming];
    outgoing.onfinish = () => {
      if (animations[0] === outgoing) previous.hidden = true;
    };
  }

  function scheduleRotation() {
    clearTimeout(timer);
    if (!autoplay || motion.matches || document.hidden || showcase.matches(":hover, :focus-within")) return;
    timer = setTimeout(() => {
      showExample((current + 1) % panels.length, 1);
      scheduleRotation();
    }, 6000);
  }

  showcaseControls.style.setProperty("--slide-duration", `${slide.duration}ms`);
  showcaseControls.hidden = false;
  showcaseControls.addEventListener("click", (event) => {
    const index = buttons.indexOf(event.target.closest("button"));
    if (index === -1) return;
    autoplay = false;
    scheduleRotation();
    showExample(index, index > current ? 1 : -1);
  });
  showcase.addEventListener("pointerenter", scheduleRotation);
  showcase.addEventListener("pointerleave", scheduleRotation);
  showcase.addEventListener("focusin", scheduleRotation);
  showcase.addEventListener("focusout", () => queueMicrotask(scheduleRotation));
  document.addEventListener("visibilitychange", scheduleRotation);
  motion.addEventListener("change", scheduleRotation);
  scheduleRotation();
}

if (navigator.clipboard) {
  const feedback = new WeakMap();
  const status = document.createElement("span");
  status.className = "copy-status";
  status.setAttribute("role", "status");
  document.body.append(status);

  for (const button of document.querySelectorAll("[data-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const code = button.closest(".listing, .command-bar").querySelector("code");
      let state = "copied";
      try {
        await navigator.clipboard.writeText(code.textContent.trimEnd());
      } catch {
        state = "failed";
      }
      clearTimeout(feedback.get(button));
      button.dataset.copyState = state;
      status.textContent = state === "copied"
        ? "Copied to clipboard."
        : "Copy failed. Select the text to copy it manually.";
      feedback.set(button, setTimeout(() => {
        delete button.dataset.copyState;
        status.textContent = "";
      }, 1800));
    });
  }
}
