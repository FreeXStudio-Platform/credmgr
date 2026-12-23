/* An entry's details in the inspector (ADR-193): the star, the description, the address, the private note and how often it was used.
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.

   What this file does with the broker, and nothing else:
     entry.about_set   {node, entry, generation, description? url? note? favourite?}   only the keys that changed; "" clears one
     audit.report      {usage}   the History tab's "Used 12 times" line; counts and times from the local log, never a value
     copy_text (shell) the address, as plain text: it is not a secret
   All of it is text a person or an import wrote: it is drawn as text, never as markup, and the address is not a link. */

import { admin, errorCode, read, write } from "../../vault/index";

/** True only in a development or test build, which may run on the in-memory example vault with no broker. */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';
const NEEDS_APP = 'This needs the CredMgr app: this page has no broker to write to. Nothing was changed.';
/** The broker's own bounds (credmgr_core about.rs). */
export const ABOUT_MAX = { description: 200, url: 2000, note: 4000 };
const dropErrors = (fe, prefix) => { const out = {}; for (const k in (fe || {})) if (!k.startsWith(prefix)) out[k] = fe[k]; return out; };
const keyOf = (node, entry) => node + '\u0000' + entry;
const chars = (t) => Array.from(t).length;

/** What is wrong with the three texts, before the broker is asked; '' when nothing is.  Pure. */
export function aboutProblem(f){
  if(chars(f.description.trim()) > ABOUT_MAX.description) return `A description is at most ${ABOUT_MAX.description} characters.`;
  if(chars(f.note.trim()) > ABOUT_MAX.note) return `A note is at most ${ABOUT_MAX.note} characters.`;
  const url = f.url.trim();
  if(!url) return '';
  if(url.length > ABOUT_MAX.url) return `An address is at most ${ABOUT_MAX.url} characters.`;
  let u = null;
  try{ u = new URL(url); }catch(e){ u = null; }
  if(!u || (u.protocol !== 'http:' && u.protocol !== 'https:') || /\s/.test(url)) return 'An address begins with http or https and has no spaces.';
  if(u.username || u.password) return 'Take the user name or password out of the address: it would be readable by agents.';
  return '';
}

/** The keys that differ from what is stored; `{}` when nothing does.  Pure. */
export function aboutPatch(f, orig){
  const out = {};
  for(const k of ['description', 'url', 'note']){ const v = f[k].trim(); if(v !== (orig[k] || '')) out[k] = v; }
  return out;
}

const DAY_MS = 86400000;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** "1 Oct", with the year when it is not this one. */
export function shortDay(secs, nowSecs){
  const d = new Date(secs * 1000), n = new Date(nowSecs * 1000);
  return `${d.getDate()} ${MONTHS[d.getMonth()]}` + (d.getFullYear() === n.getFullYear() ? '' : ` ${d.getFullYear()}`);
}
/** "Used 12 times since 1 Oct, last yesterday".  `null` is a log that cannot say, which is not "never".  Pure. */
export function usageText(u, nowSecs){
  if(!u) return 'How often it was used is not known.';
  const since = shortDay(u.since, nowSecs);
  if(!u.uses) return `Not used since ${since}.`;
  const start = (secs) => { const d = new Date(secs * 1000); return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(); };
  const days = u.lastUsedAt === null ? null : Math.round((start(nowSecs) - start(u.lastUsedAt)) / DAY_MS);
  const last = days === null ? '' : `, last ${days <= 0 ? 'today' : days === 1 ? 'yesterday' : shortDay(u.lastUsedAt, nowSecs)}`;
  return `Used ${u.uses === 1 ? 'once' : u.uses + ' times'} since ${since}${last}.`;
}

export const detailsMethods = {
  async toggleFavourite(node, en, on){
    if(this._starring) return;
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.notify('info', NEEDS_APP); return; }
    this._starring = true;
    try{
      const r = await write.setAbout(this.model, node, en.id, { favourite: on });
      if(r.readbackError) this.savedButNotRefreshed(r.readbackError, on ? 'Added to favourites.' : 'Removed from favourites.');
    }catch(e){
      this.routeError(e, { op: 'entry.about_set', node, entry: en.id });
    }finally{
      this._starring = false;
    }
  },
  openDetailsDlg(node, en, about){
    const orig = { description: about.description || '', url: about.url || '', note: about.note || '' };
    this.setState((st) => ({ dialog: 'details', fieldMenu: null, ctx: null, fieldErrors: dropErrors(st.fieldErrors, 'about.'),
      detailsForm: { node, entry: en.id, entryName: en.name, ...orig, orig, busy: false } }));
  },
  closeDetailsDlg(){ this.setState((st) => ({ dialog: null, detailsForm: null, fieldErrors: dropErrors(st.fieldErrors, 'about.') })); },
  setDetailsForm(patch, keepErrors){
    this.setState((st) => (st.detailsForm ? { detailsForm: { ...st.detailsForm, ...patch }, ...(keepErrors ? {} : { fieldErrors: dropErrors(st.fieldErrors, 'about.') }) } : null));
  },
  /** The note is private: any way of closing the dialog (Escape, the scrim, a lock) leaves no form behind. */
  scheduleDetailsWipe(){
    if(this._detailsWipeQueued || this.state.dialog === 'details' || !this.state.detailsForm) return;
    this._detailsWipeQueued = true;
    queueMicrotask(() => { this._detailsWipeQueued = false; if(this._mounted && this.state.dialog !== 'details' && this.state.detailsForm) this.setState({ detailsForm: null }); });
  },
  async saveDetails(){
    const f = this.state.detailsForm;
    if(!f || f.busy || this._savingDetails || aboutProblem(f)) return;
    const patch = aboutPatch(f, f.orig);
    if(!Object.keys(patch).length) return;
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.notify('info', NEEDS_APP); return; }
    this._savingDetails = true;
    this.setDetailsForm({ busy: true });
    let r;
    try{
      r = await write.setAbout(this.model, f.node, f.entry, patch);
    }catch(e){
      const route = this.routeError(e, { op: 'entry.about_set', node: f.node, entry: f.entry, field: 'about.save', inlineRendered: true });
      if(route && route.route === 'refresh' && errorCode(e) === 'not_found') this.closeDetailsDlg();
      else this.setDetailsForm({ busy: false }, true);
      return;
    }finally{
      this._savingDetails = false;
    }
    this.closeDetailsDlg();
    const text = `Details of “${f.entryName}” saved.`;
    if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text);
    else this.notify('success', text);
  },
  async copyAddress(url){
    try{ await admin.copyPlainText(url); this.notify('success', 'Address copied.'); }
    catch(e){ this.notify('error', 'The clipboard could not be written. Nothing was copied.'); }
  },
  /** How often the open entry was used, once per opening of its History tab.  A failure is "not known": the trail below is still shown. */
  async loadUsage(node, entry){
    const key = keyOf(node, entry);
    this.setState({ usageView: { key, loading: true, usage: null } });
    let usage = null;
    try{ usage = await read.entryUsage(this.model, node, entry); }catch(e){ usage = null; }
    this.setState((st) => (st.usageView && st.usageView.key === key ? { usageView: { key, loading: false, usage } } : null));
  },

  rvDetails(c){
    const { s, sel, v } = c;
    this.scheduleDetailsWipe();
    const nodeId = s.selected && s.selected !== '__orphan' && sel ? sel.id : null;
    const entryId = nodeId && s.openEntry ? s.openEntry : null;
    const key = entryId ? keyOf(nodeId, entryId) : null;
    const detail = key ? this.model.detail(nodeId, entryId) : undefined;
    const en = entryId ? (((v.entries || {})[nodeId] || []).find((x) => x.id === entryId) || null) : null;
    const usable = !!(detail && en && !sel.gate.locked);
    const known = usable && detail.about !== undefined; // undefined: a broker (or a login) that says nothing about details
    const about = known ? detail.about : null; // null: the project's details cannot be read
    const f = s.detailsForm, open = s.dialog === 'details' && !!f;
    const problem = open ? aboutProblem(f) : '';
    const err = open ? ((s.fieldErrors || {})['about.save'] || problem) : '';
    const noteOpen = !!key && s.noteOpen === key;
    const onHistory = !!key && !!s.entryTab && s.entryTab.key === key && s.entryTab.tab === 'history';
    const uv = s.usageView && s.usageView.key === key ? s.usageView : null;
    if(onHistory && usable && !uv && this.model.kind === 'bridge') setTimeout(() => { if(!this.state.usageView || this.state.usageView.key !== key) this.loadUsage(nodeId, entryId); }, 0); // never start a request from inside a render
    const fav = !!(about && about.favourite);
    return {
      starShow: !!about,
      starGlyph: fav ? '★' : '☆',
      starOn: fav ? 'true' : 'false',
      starColor: fav ? 'var(--sig)' : 'var(--mute)',
      starToggle: () => { if(about) this.toggleFavourite(nodeId, en, !fav); },
      aboutDescShow: !!(about && about.description),
      aboutDesc: about && about.description ? about.description : '',
      aboutUrlShow: !!(about && about.url),
      aboutUrl: about && about.url ? about.url : '',
      aboutUrlCopy: () => { if(about && about.url) this.copyAddress(about.url); },
      aboutNoteShow: !!(about && about.note),
      aboutNoteLabel: noteOpen ? 'Hide note' : 'Show note',
      aboutNoteExpanded: noteOpen ? 'true' : 'false',
      aboutNoteToggle: () => this.setState((st) => ({ noteOpen: st.noteOpen === key ? null : key })),
      aboutNoteOpen: !!(about && about.note) && noteOpen,
      aboutNote: about && about.note ? about.note : '',
      aboutUnreadable: known && about === null,
      aboutEditShow: !!about,
      aboutEdit: () => { if(about) this.openDetailsDlg(nodeId, en, about); },

      histUsageShow: onHistory && !!uv && !uv.loading,
      histUsage: uv && !uv.loading ? usageText(uv.usage, Math.floor(Date.now() / 1000)) : '',

      dlgDetails: open,
      deEntry: open ? f.entryName : '',
      deDesc: open ? f.description : '',
      onDeDesc: (ev) => this.setDetailsForm({ description: ev.target.value }),
      deUrl: open ? f.url : '',
      onDeUrl: (ev) => this.setDetailsForm({ url: ev.target.value }),
      deNote: open ? f.note : '',
      onDeNote: (ev) => this.setDetailsForm({ note: ev.target.value }),
      deErrShow: !!err,
      deErr: err,
      deSaveDisabled: !open || f.busy || !!problem || !Object.keys(aboutPatch(f, f.orig)).length,
      deSaveLabel: open && f.busy ? 'Saving…' : 'Save details',
      saveDetailsForm: () => this.saveDetails(),
      cancelDetailsDlg: () => this.closeDetailsDlg(),
    };
  },
};
