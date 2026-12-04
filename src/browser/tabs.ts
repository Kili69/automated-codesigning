export function attachTabs(tabs: readonly {
  tab: HTMLButtonElement | undefined; panel: HTMLElement | undefined;
}[], onSelect?: (index: number) => void) {
  function activate(index: number, focus = false): void {
    for (const [position, { tab, panel }] of tabs.entries()) {
      if (!tab || !panel) continue;
      const selected = position === index;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      panel.hidden = !selected;
      if (selected && focus) tab.focus();
    }
    onSelect?.(index);
  }
  tabs.forEach(({ tab }, index) => {
    if (!tab) return;
    tab.onclick = () => activate(index);
    tab.onkeydown = event => {
      const target = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1
        : event.key === "ArrowRight" ? (index + 1) % tabs.length
        : event.key === "ArrowLeft" ? (index + tabs.length - 1) % tabs.length : undefined;
      if (target === undefined) return;
      event.preventDefault();
      activate(target, true);
    };
  });
  return activate;
}
