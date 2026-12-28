"""
DOM enumeration helpers for the SPA explorer.

These are the JavaScript snippets the explorer runs via ``page.evaluate`` to
discover client-side routes and forms, piercing OPEN shadow DOM (which a plain
``document.querySelectorAll`` and the custom collector in the old crawler do
not). Kept out of the explorer logic so the big JS strings stay in one place.
"""

from __future__ import annotations

# Selectors whose elements commonly reveal a hidden menu on hover/focus. The
# explorer hovers these before enumerating, so dropdown/flyout items that are
# display:none until hover become visible and clickable.
MENU_TRIGGER_SELECTORS = (
    "[aria-haspopup]",
    "[aria-expanded='false']",
    ".dropdown-toggle",
    "[role='menubar'] [role='button']",
    "[role='navigation'] [aria-expanded]",
    "[data-toggle='dropdown']",
)

# What counts as an open dialog. The JS snippets below and the copilot snapshot carry
# the same literal, so code that detects a dialog and code that acts in it must agree.
DIALOG_SEL = (
    'dialog[open],[role="dialog"],[role="alertdialog"],[aria-modal="true"],'
    '.modal.show,.drawer.open'
)

# Recursively walk the document AND open shadow roots, collecting candidate
# client-side route targets. Returns absolute URLs (resolved against origin).
# Covers <a href>, Angular routerLink (attribute + ng-reflect mirror), data-href,
# and hash routes (#/...). Static assets and javascript:/mailto: are dropped.
COLLECT_ROUTES_JS = r"""
() => {
  const origin = window.location.origin;
  const out = new Set();
  const addRaw = (h) => {
    if (!h) return;
    const v = String(h).trim();
    if (!v || v.startsWith('javascript:') || v.startsWith('mailto:') || v.startsWith('tel:')) return;
    try {
      if (v.startsWith('#')) { out.add(origin + window.location.pathname + v); return; }
      const abs = new URL(v, window.location.href).href;
      out.add(abs);
    } catch (e) { /* ignore unparseable */ }
  };
  const scan = (root) => {
    let els;
    try { els = root.querySelectorAll('a[href],[routerLink],[ng-reflect-router-link],[data-href],[ng-href]'); }
    catch (e) { return; }
    els.forEach(el => {
      addRaw(el.getAttribute('href'));
      addRaw(el.getAttribute('routerLink'));
      addRaw(el.getAttribute('ng-reflect-router-link'));
      addRaw(el.getAttribute('data-href'));
      addRaw(el.getAttribute('ng-href'));
    });
    // descend open shadow roots
    try {
      root.querySelectorAll('*').forEach(node => { if (node.shadowRoot) scan(node.shadowRoot); });
    } catch (e) { /* ignore */ }
  };
  scan(document);
  return [...out];
}
"""

# Tag every interactive-LOOKING element (piercing open shadow DOM) with a marker
# attribute so Playwright can query handles to them. SPAs build nav from <div>/
# <span> with click handlers, role=, tabindex, or cursor:pointer — not just <a>/
# <button>. Returns the count tagged. This is the "clickable detector": we treat
# an element as clickable if it has an onclick attr, an interactive ARIA role, a
# tabindex, or a computed `cursor: pointer`. (Listeners added via addEventListener
# with no onclick attr are approximated by role/cursor; full detection needs CDP.)
TAG_CLICKABLES_JS = r"""
() => {
  const INTERACTIVE_ROLES = new Set(["button","link","tab","menuitem","option","treeitem","checkbox","radio","switch","menuitemcheckbox","menuitemradio"]);
  let n = 0;
  const mark = (el) => { try { el.setAttribute("data-dast-clickable","1"); n++; } catch(e){} };
  const consider = (el) => {
    try {
      if (el.hasAttribute("data-dast-clickable")) return;
      const tag = el.tagName ? el.tagName.toLowerCase() : "";
      if (tag === "a" || tag === "button") { mark(el); return; }
      if (el.hasAttribute("onclick") || el.hasAttribute("routerLink") || el.hasAttribute("ng-reflect-router-link") || el.hasAttribute("data-href")) { mark(el); return; }
      const role = (el.getAttribute && el.getAttribute("role")) || "";
      if (INTERACTIVE_ROLES.has(role)) { mark(el); return; }
      const ti = el.getAttribute && el.getAttribute("tabindex");
      if (ti !== null && ti !== undefined && ti !== "-1") { mark(el); return; }
      const cs = window.getComputedStyle(el);
      if (cs && cs.cursor === "pointer") { mark(el); return; }
    } catch(e){}
  };
  const scan = (root) => {
    let els; try { els = root.querySelectorAll("*"); } catch(e){ return; }
    els.forEach(el => { consider(el); if (el.shadowRoot) scan(el.shadowRoot); });
  };
  scan(document);
  return n;
}
"""


# Enumerate forms (document + open shadow roots) with their fields, so the
# explorer can decide what to fill. Also surfaces form-less field groups inside
# an open modal/dialog (React/Vue SPAs frequently handle submission via button
# onClick without a <form> wrapper), and orders dialog-hosted forms first so an
# open modal is filled before background forms.
COLLECT_FORMS_JS = r"""
() => {
  const DIALOG_SEL = 'dialog[open],[role="dialog"],[role="alertdialog"],[aria-modal="true"],.modal.show,.drawer.open';
  const isVis = (el) => {
    try {
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
    } catch (e) { return false; }
  };
  const mapField = (el) => {
    const style = window.getComputedStyle(el);
    const type = (el.getAttribute('type') || '').toLowerCase();
    const isFile = type === 'file';
    // Custom styled file inputs often have 0x0 or opacity:0 while remaining active via setInputFiles.
    const hidden = type === 'hidden' || (!isFile && (style.display === 'none' || style.visibility === 'hidden'));
    const invalid = el.getAttribute('aria-invalid') === 'true'
      || (typeof el.checkValidity === 'function' && !!el.value && !el.checkValidity());
    return {
      tag: el.tagName.toLowerCase(),
      type,
      role: (el.getAttribute('role') || '').toLowerCase(),
      name: el.getAttribute('name') || '',
      id: el.id || '',
      accept: el.getAttribute('accept') || '',
      min: el.getAttribute('min') || '',
      max: el.getAttribute('max') || '',
      maxlength: el.maxLength > 0 ? el.maxLength : 0,
      placeholder: el.getAttribute('placeholder') || '',
      pattern: el.getAttribute('pattern') || '',
      required: el.required || el.getAttribute('aria-required') === 'true' || false,
      invalid,
      hidden,
    };
  };
  const forms = [];
  const seenInputs = new WeakSet();
  const scan = (root) => {
    let fs;
    try { fs = root.querySelectorAll('form'); } catch (e) { return; }
    fs.forEach((f) => {
      if (forms.length >= 25) return;
      const fields = [];
      f.querySelectorAll('input,select,textarea,[role="combobox"]').forEach(el => {
        seenInputs.add(el);
        if (fields.length >= 40) return;
        fields.push(mapField(el));
      });
      const inDialog = !!(f.closest && f.closest(DIALOG_SEL));
      const action = f.getAttribute('action') || '';
      const method = (f.getAttribute('method') || 'get').toLowerCase();
      const names = fields.filter(x => !x.hidden).map(x => x.name || x.id || x.type).join(',');
      forms.push({
        index: forms.length,
        action,
        method,
        in_dialog: inDialog,
        formless: false,
        signature: `${inDialog ? 'dlg' : 'page'}|${method}|${action}|${names}`,
        fields,
      });
    });
    // Form-less modal/dialog input groups (SPA dialogs driven by button onClick).
    let dialogs = [];
    try { dialogs = [...root.querySelectorAll(DIALOG_SEL)].filter(isVis); } catch (e) {}
    dialogs.forEach((dlg) => {
      if (forms.length >= 25) return;
      const orphanInputs = [...dlg.querySelectorAll('input,select,textarea,[role="combobox"]')]
        .filter(el => !seenInputs.has(el) && !(el.closest && el.closest('form')));
      if (!orphanInputs.length) return;
      const fields = orphanInputs.slice(0, 40).map(mapField);
      const names = fields.filter(x => !x.hidden).map(x => x.name || x.id || x.type).join(',');
      if (!names) return;
      const dlgId = dlg.id || dlg.getAttribute('aria-label') || 'dialog';
      forms.push({
        index: forms.length,
        action: '',
        method: 'post',
        in_dialog: true,
        formless: true,
        dialog_id: dlgId,
        signature: `dlg-formless|${dlgId}|${names}`,
        fields,
      });
    });
    try {
      root.querySelectorAll('*').forEach(node => { if (node.shadowRoot) scan(node.shadowRoot); });
    } catch (e) { /* ignore */ }
  };
  scan(document);
  forms.sort((a, b) => Number(b.in_dialog) - Number(a.in_dialog));
  return forms;
}
"""

# Lightweight structural snapshot of in-page UI state (open modals/drawers,
# mounted forms, link count, and visible validation errors) so the explorer can
# detect non-URL state transitions after clicking an onClick control.
DOM_STATE_JS = r"""
() => {
  const DIALOG_SEL = 'dialog[open],[role="dialog"],[role="alertdialog"],[aria-modal="true"],.modal.show,.drawer.open';
  const ERROR_SEL = '[role="alert"],.error,.field-error,.invalid-feedback,.toast-error,[aria-invalid="true"]';
  const isVis = (el) => {
    try {
      const r = el.getBoundingClientRect();
      const s = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
    } catch (e) { return false; }
  };
  const dialogKeys = [];
  const formSigs = [];
  const errors = [];
  let routeCount = 0;
  const scan = (root) => {
    try {
      routeCount += root.querySelectorAll('a[href],[routerLink],[ng-reflect-router-link],[data-href]').length;
    } catch (e) {}
    try {
      root.querySelectorAll(DIALOG_SEL).forEach(d => {
        if (!isVis(d) || dialogKeys.length >= 10) return;
        const heading = d.querySelector('h1,h2,h3,h4,[class*="title"]');
        const label = d.id || d.getAttribute('aria-label')
          || (heading && (heading.innerText || heading.textContent || '').trim().slice(0, 40))
          || (d.innerText || '').trim().slice(0, 40) || 'dialog';
        dialogKeys.push(label);
      });
    } catch (e) {}
    try {
      root.querySelectorAll('form').forEach(f => {
        if (!isVis(f) || formSigs.length >= 25) return;
        const names = [...f.querySelectorAll('input,select,textarea')]
          .map(i => i.getAttribute('name') || i.id || i.getAttribute('type') || '').join(',');
        formSigs.push(`${f.getAttribute('action') || ''}|${names}`);
      });
    } catch (e) {}
    try {
      root.querySelectorAll(ERROR_SEL).forEach(e => {
        if (!isVis(e) || errors.length >= 8) return;
        const txt = (e.innerText || e.textContent || e.getAttribute('aria-label') || '').trim().slice(0, 120);
        if (txt && !errors.includes(txt)) errors.push(txt);
      });
    } catch (e) {}
    try {
      root.querySelectorAll('*').forEach(node => { if (node.shadowRoot) scan(node.shadowRoot); });
    } catch (e) {}
  };
  scan(document);
  return {
    dialog_keys: [...new Set(dialogKeys)],
    form_sigs: [...new Set(formSigs)],
    validation_errors: errors,
    route_count: routeCount,
  };
}
"""
