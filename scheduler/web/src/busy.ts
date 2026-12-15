// Whether a page holds work that a reload would lose. Nothing here knows about Nexus: it looks
// at the elements inside one root, so it serves a whole page and a part mounted in a host alike.
//
// The root is busy while one of these is inside it:
//  - an open dialog or drawer;
//  - a field the user changed and that does not hold its earlier value again. A value the page
//    itself put there (a default, a prefilled form) does not count until the user changes it;
//  - an element marked data-unsaved="true", for a draft that is not in a field (a list being put
//    together) or whose fields are replaced while they are edited.
// Fields that hold no work (a filter, a view choice, a switch that applies at once) are left out
// with data-busy-ignore on them or on an element around them; search fields are always left out.

const OPEN = "void-dialog[open], void-drawer[open], dialog[open]";
const UNSAVED = "[data-unsaved='true']";
const FIELDS = "input, textarea, select, void-switch";
const IGNORED = "[data-busy-ignore], [role='search'], input[type='search'], input[type='hidden'], input[type='button'], input[type='submit'], input[type='reset']";

type Field = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | (HTMLElement & { checked: boolean });

// base is the value the page gave the field; edited is true from the user's first change until
// the field holds base again.
const fields = new WeakMap<Field, { base: string; edited: boolean }>();

function valueOf(el: Field): string {
  if (el.localName === "void-switch" || (el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "radio"))) return String((el as { checked: boolean }).checked);
  return (el as HTMLInputElement).value;
}

function isEdited(el: Field): boolean {
  const value = valueOf(el);
  const known = fields.get(el);
  if (!known) fields.set(el, { base: value, edited: false });
  else if (!known.edited) known.base = value;
  else if (known.base === value) known.edited = false;
  return known?.edited ?? false;
}

function isBusy(root: Element): boolean {
  let edited = false;
  // every field is visited, also after the first edited one: the visit keeps its base current
  for (const el of root.querySelectorAll<Field>(FIELDS)) if (!el.closest(IGNORED) && isEdited(el)) edited = true;
  return edited || root.querySelector(`${OPEN}, ${UNSAVED}`) !== null;
}

// markSaved says that what the fields inside el hold now is saved: it is their new base.
export function markSaved(el: Element | undefined) {
  for (const f of el?.querySelectorAll<Field>(FIELDS) ?? []) fields.set(f, { base: valueOf(f), edited: false });
}

export interface BusyWatch {
  busy(): boolean;
  stop(): void;
}

// watchBusy follows root and calls onChange each time it becomes busy or stops being busy.
export function watchBusy(root: HTMLElement, onChange?: (busy: boolean) => void): BusyWatch {
  let last = false;
  let poll: ReturnType<typeof setInterval> | undefined;
  const check = () => {
    const busy = isBusy(root);
    if (busy === last) return busy;
    last = busy;
    clearInterval(poll);
    // a field the page empties by itself (a form that was sent) fires no event and changes no element
    if (busy) poll = setInterval(check, 500);
    onChange?.(busy);
    return busy;
  };
  const onEdit = (e: Event) => {
    const target = e.target as Element;
    // a component that steps its own field (void-number-input) reports the change, not the field
    const changed = target.matches(FIELDS) ? [target] : [...target.children].filter((c) => c.matches(FIELDS));
    for (const el of changed as Field[]) {
      const known = fields.get(el);
      if (known) known.edited = true;
      else fields.set(el, { base: (el as HTMLInputElement).defaultValue ?? "", edited: true });
    }
    check();
  };
  const edits = ["input", "change", "void-input", "void-change"];
  for (const name of edits) root.addEventListener(name, onEdit, true);
  root.addEventListener("focusin", check, true); // the last look at a value before the user changes it
  const seen = new MutationObserver(check);
  seen.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ["open", "data-unsaved"] });
  check();
  return {
    busy: check,
    stop() {
      for (const name of edits) root.removeEventListener(name, onEdit, true);
      root.removeEventListener("focusin", check, true);
      seen.disconnect();
      clearInterval(poll);
    },
  };
}
