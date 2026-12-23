'use strict';

function createGroupedDropdown(root, onChange) {
  const trigger = root.querySelector('.grouped-dropdown-trigger');
  const valueLabel = trigger.querySelector('.grouped-dropdown-value');
  const popup = root.querySelector('.grouped-dropdown-popover');
  const list = popup.querySelector('[role="listbox"]');
  let items = [];
  let activeIndex = -1;

  function updateScrollFade(element) {
    element.toggleAttribute('data-fade-top', element.scrollTop > 1);
    element.toggleAttribute('data-fade-bottom', element.scrollHeight - element.clientHeight - element.scrollTop > 1);
  }

  function close(restoreFocus = false) {
    popup.hidden = true;
    trigger.setAttribute('aria-expanded', 'false');
    list.removeAttribute('aria-activedescendant');
    items[activeIndex]?.removeAttribute('data-active');
    activeIndex = -1;
    if (restoreFocus) trigger.focus({ preventScroll: true });
  }

  function activate(index) {
    if (!items.length) return;
    items[activeIndex]?.removeAttribute('data-active');
    activeIndex = Math.max(0, Math.min(items.length - 1, index));
    const item = items[activeIndex];
    item.setAttribute('data-active', '');
    list.setAttribute('aria-activedescendant', item.id);
    const bounds = list.getBoundingClientRect();
    const row = item.getBoundingClientRect();
    if (row.top < bounds.top + 10) list.scrollTop -= bounds.top + 10 - row.top;
    if (row.bottom > bounds.bottom - 10) list.scrollTop += row.bottom - bounds.bottom + 10;
    updateScrollFade(list);
  }

  function open() {
    if (trigger.disabled) return;
    popup.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');
    const boundary = root.closest('dialog')?.getBoundingClientRect() ?? { top: 0, bottom: innerHeight };
    const box = trigger.getBoundingClientRect();
    const below = Math.min(innerHeight, boundary.bottom) - box.bottom - 12;
    const above = box.top - Math.max(0, boundary.top) - 12;
    const up = below < Math.min(300, list.scrollHeight) && above > below;
    root.toggleAttribute('data-open-up', up);
    list.style.maxHeight = Math.max(60, Math.min(300, up ? above : below)) + 'px';
    list.focus({ preventScroll: true });
    const selected = items.findIndex(item => item.getAttribute('aria-selected') === 'true');
    activate(Math.max(0, selected));
  }

  function choose(item) {
    if (!item) return;
    close(true);
    onChange(item.dataset.value);
  }

  trigger.addEventListener('click', () => popup.hidden ? open() : close(true));
  list.addEventListener('click', event => choose(event.target.closest('[role="option"]')));
  list.addEventListener('scroll', () => updateScrollFade(list), { passive: true });
  root.addEventListener('keydown', event => {
    if (popup.hidden) {
      if (event.target === trigger && ['ArrowDown', 'ArrowUp'].includes(event.key)) {
        event.preventDefault();
        open();
      }
      return;
    }
    if (event.key === 'Tab') {
      close(true);
      return;
    }
    switch (event.key) {
      case 'ArrowDown': activate(activeIndex + 1); break;
      case 'ArrowUp': activate(activeIndex - 1); break;
      case 'Home': activate(0); break;
      case 'End': activate(items.length - 1); break;
      case 'Enter':
      case ' ': choose(items[activeIndex]); break;
      case 'Escape': close(true); break;
      default: return;
    }
    event.preventDefault();
    event.stopPropagation();
  });
  root.addEventListener('focusout', event => {
    if (event.relatedTarget && !root.contains(event.relatedTarget)) close();
  });
  document.addEventListener('pointerdown', event => {
    if (!root.contains(event.target) && !popup.hidden) close();
  });
  window.addEventListener('resize', () => { if (!popup.hidden) close(); });

  return {
    setGroups(groups, value) {
      close();
      items = [];
      let selectedLabel = '';
      const sections = groups.map(group => {
        const section = document.createElement('div');
        section.className = 'grouped-dropdown-group';
        section.setAttribute('role', 'group');
        section.setAttribute('aria-label', group.label);
        const heading = document.createElement('div');
        heading.className = 'grouped-dropdown-heading';
        heading.setAttribute('aria-hidden', 'true');
        heading.textContent = group.label;
        section.append(heading);
        for (const option of group.options) {
          const item = document.createElement('button');
          item.type = 'button';
          item.className = 'grouped-dropdown-option';
          item.id = `${list.id}-${items.length}`;
          item.tabIndex = -1;
          item.dataset.value = String(option.value);
          item.setAttribute('role', 'option');
          item.setAttribute('aria-label', option.display);
          const selected = String(option.value) === String(value);
          item.setAttribute('aria-selected', String(selected));
          if (selected) selectedLabel = option.display;
          const label = document.createElement('span');
          label.textContent = option.label;
          item.append(label);
          item.insertAdjacentHTML('beforeend', '<svg class="i" viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 4 4 10-10"/></svg>');
          section.append(item);
          items.push(item);
        }
        return section;
      });
      list.replaceChildren(...sections);
      valueLabel.textContent = selectedLabel || 'Select profile';
      trigger.setAttribute('aria-label', selectedLabel ? `Connection profile: ${selectedLabel}` : 'Connection profile');
      trigger.disabled = !items.length;
    },
  };
}

