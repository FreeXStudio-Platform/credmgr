/* The entry inspector's "Move to project…" and its dialog (ADR-158: `entry.move`).
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.

   What this file does with the broker, and nothing else:
     entry.move   {node, entry, to, generation}   the dialog's Move button; the value is re-sealed inside the broker and never reaches the page
     vault.doctor_apply {moves, reason}           the same dialog for several entries picked in the project's list (ADR-194): one request, one proof
   The tidy-up overlay (tidy.js, ADR-161) opens the same dialog for a "Move to <project>" proposal, with that project chosen.
   The broker asks for the second factor and Touch ID itself (the shell answers Touch ID; a missing code is the app's 2FA prompt), so the
   dialog asks for neither.  What the move does not carry (grants on the entry, its Undo history) is said in the dialog before the press
   and counted in the message after it, from the broker's own answer. */

import { errorCode, write } from "../../vault/index";
import { undoLoss } from "./tidy.js";
import { activeTagFilter, filterByTag } from "./finder.js";

/** True only in a development or test build, which may run on the in-memory example vault with no broker. Folds to `false` in a release build. */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';
const NEEDS_APP = 'This needs the CredMgr app: this page has no broker to write to. Nothing was changed.';
const dropErrors = (fe, prefix) => { const out = {}; for (const k in (fe || {})) if (!k.startsWith(prefix)) out[k] = fe[k]; return out; };
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/**
 * The nodes an entry of `from` can move to: every other node of the vault that is not locked.  A locked node is refused by the broker
 * (`node_locked`), so it is not offered.  Pure: `nodes` is the model's node list.
 */
export function moveTargets(nodes, from){
  return (nodes || []).filter((n) => n && n.id !== from && !(n.gate && n.gate.locked)).map((n) => ({ id: n.id, label: n.label }));
}

/** The message after a move, from the broker's answer: where it went, and what did not go with it. */
export function movedText(name, toLabel, r){
  const parts = [`“${name}” moved to ${toLabel}.`];
  const revoked = Array.isArray(r && r.grantsRevoked) ? r.grantsRevoked.length : 0;
  if(revoked) parts.push(`${plural(revoked, 'grant on it was', 'grants on it were')} revoked.`);
  const dropped = r && typeof r.historyDropped === 'number' ? r.historyDropped : 0;
  if(dropped) parts.push(`${plural(dropped, 'earlier value', 'earlier values')} kept for Undo ${dropped === 1 ? 'was' : 'were'} dropped.`);
  return parts.join(' ');
}

export const moveMethods = {
  /** `opts` (ADR-161): the tidy-up overlay opens this dialog with its proposal's destination chosen (`to`) and `origin: 'tidy'`. */
  openMoveDlg(node, en, opts){
    const targets = moveTargets(this.vault.nodes, node);
    const want = opts && opts.to && targets.some((t) => t.id === opts.to) ? opts.to : null;
    this.setState((st) => ({ dialog: 'move', fieldMenu: null, ctx: null, fieldErrors: dropErrors(st.fieldErrors, 'move.'),
      moveForm: { node, entry: en.id, entryName: en.name, to: want || (targets.length ? targets[0].id : ''), busy: false, origin: (opts && opts.origin) || null } }));
  },
  // ───────────── several at once ─────────────
  /** The project's list with a check box on every row.  The ticks belong to this project: selecting another one drops them (rvMove). */
  startPicking(node){ this.setState({ picking: { node, ids: [] } }); },
  togglePick(id){
    this.setState((st) => (st.picking ? { picking: { ...st.picking, ids: st.picking.ids.includes(id) ? st.picking.ids.filter((x) => x !== id) : [...st.picking.ids, id] } } : null));
  },
  openMoveMany(node, list){
    if(list.length === 1){ this.openMoveDlg(node, list[0], { origin: 'pick' }); return; }
    this.openMoveDlg(node, { id: null, name: plural(list.length, 'entry', 'entries') }, { origin: 'pick' });
    this.setMoveForm({ many: list.map((e) => ({ id: e.id, name: e.name })) });
  },
  /** One request for the whole list.  The broker checks every step before the first, then stops at one that fails and says how far it came. */
  async saveMoveMany(f){
    this._moving = true;
    this.setMoveForm({ busy: true });
    const toLabel = this.labelOf(f.to);
    let r;
    try{
      r = await write.applyDoctorPlan(this.model, f.many.map((e) => ({ node: f.node, entry: e.id, to: f.to, generation: write.generationOf(this.model, f.node, e.id) })), 'moved by hand');
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'vault.doctor_apply', node: f.node, field: 'move.save', inlineRendered: true });
      if(code === 'entry_exists') this.setState((st) => ({ fieldErrors: { ...(st.fieldErrors || {}), 'move.save': `${toLabel} already has an entry with one of these names. Nothing was moved.` } }));
      this.setMoveForm({ busy: false }, true);
      return;
    }finally{
      this._moving = false;
    }
    const n = Array.isArray(r.applied) ? r.applied.length : 0, back = r.undo && Array.isArray(r.undo.moves) ? r.undo.moves : [];
    this.setState((st) => ({ dialog: null, moveForm: null, picking: null, fieldErrors: dropErrors(st.fieldErrors, 'move.'),
      ...(back.length ? { tidyUndo: { moves: back, count: back.length, loss: undoLoss(r), busy: false, error: '' } } : {}) }));
    const stopped = r.complete ? '' : ` It stopped there${r.stopped && r.stopped.code ? ` (${r.stopped.code})` : ''}: ${plural(r.notApplied || f.many.length - n, 'entry was', 'entries were')} not moved.`;
    const text = `${plural(n, 'entry', 'entries')} moved to ${toLabel}.${stopped}${back.length ? ' Check-up can undo this until you lock.' : ''}`;
    if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text);
    else this.notify(r.complete ? 'success' : 'warn', text);
    this.buildEntryNodes(f.node); this.renderGraph();
  },
  closeMoveDlg(){ this.setState((st) => ({ dialog: null, moveForm: null, fieldErrors: dropErrors(st.fieldErrors, 'move.') })); },
  setMoveForm(patch, keepErrors){
    this.setState((st) => (st.moveForm ? { moveForm: { ...st.moveForm, ...patch }, ...(keepErrors ? {} : { fieldErrors: dropErrors(st.fieldErrors, 'move.') }) } : null));
  },
  /**
   * One broker call.  Only that call is inside the try: once the broker has moved the entry, nothing after it may read as "Nothing was
   * changed".  Then the inspector follows the entry to its new node, so the person sees where it went.
   */
  async saveMove(){
    const f = this.state.moveForm;
    if(!f || f.busy || !f.to || this._moving) return;
    if(!moveTargets(this.vault.nodes, f.node).some((t) => t.id === f.to)) return;
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.notify('info', NEEDS_APP); return; }
    if(f.many) return this.saveMoveMany(f);
    this._moving = true;
    this.setMoveForm({ busy: true });
    const toLabel = this.labelOf(f.to);
    let r;
    try{
      r = await write.moveEntry(this.model, f.node, f.entry, f.to);
    }catch(e){
      // A refused call moved nothing.  `entry_exists` is the destination's name clash, said in the dialog; a stale generation
      // re-reads the node (routeError) and keeps the dialog for a retry; a missing entry closes it.
      const code = errorCode(e);
      const route = this.routeError(e, { op: 'entry.move', node: f.node, entry: f.entry, field: 'move.save', inlineRendered: true });
      if(code === 'entry_exists') this.setState((st) => ({ fieldErrors: { ...(st.fieldErrors || {}), 'move.save': `${toLabel} already has an entry called “${f.entryName}” or one of its other names. Rename one of them first. Nothing was moved.` } }));
      if(route && route.route === 'refresh' && code === 'not_found') this.closeMoveDlg();
      else this.setMoveForm({ busy: false }, true);
      return;
    }finally{
      this._moving = false;
    }
    this.setState((st) => ({ dialog: null, moveForm: null, picking: null, fieldErrors: dropErrors(st.fieldErrors, 'move.'), historyView: null, entryTab: null }));
    const text = movedText(f.entryName, toLabel, r);
    if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text);
    else this.notify('success', text);
    // ADR-161: from the tidy-up overlay, the person stays on its list, which is read again.
    if(f.origin === 'tidy'){ this.runTidy(); return; }
    this.select(f.to);
    this.setState({ openEntry: r.entry || f.entry });
  },

  rvMove(c){
    const { s, sel, v } = c;
    const nodeId = s.selected && s.selected !== '__orphan' && sel ? sel.id : null;
    const entryId = nodeId && s.openEntry ? s.openEntry : null;
    const detail = entryId ? this.model.detail(nodeId, entryId) : undefined;
    const en = entryId ? (((v.entries || {})[nodeId] || []).find((x) => x.id === entryId) || null) : null;
    const usable = !!(detail && en && !sel.gate.locked);
    const targets = usable ? moveTargets(this.vault.nodes, nodeId) : [];

    // several at once: only on a project's own list, and only what the list shows
    const list = nodeId && !entryId && sel && !sel.gate.locked ? ((v.entries || {})[nodeId] || []) : [];
    const canPick = list.length > 1 && moveTargets(this.vault.nodes, nodeId).length > 0;
    const picking = canPick && s.picking && s.picking.node === nodeId ? s.picking : null;
    const shown = picking ? filterByTag(list, activeTagFilter(s.tagFilter, nodeId, list)) : [];
    const picked = shown.filter((e) => picking.ids.includes(e.id));

    const f = s.moveForm, open = s.dialog === 'move' && !!f;
    const opts = open ? moveTargets(this.vault.nodes, f.node) : [];
    const err = open ? ((s.fieldErrors || {})['move.save'] || '') : '';
    return {
      moveBtnShow: usable && targets.length > 0,
      moveOpen: () => { if(usable && targets.length) this.openMoveDlg(nodeId, en); },

      dlgMove: open,
      pickStartShow: canPick && !picking,
      pickStart: () => this.startPicking(nodeId),
      pickOn: !!picking,
      pickCount: picked.length ? `${picked.length} of ${shown.length} selected` : 'Tick the entries to move',
      pickAllLabel: shown.length && picked.length === shown.length ? 'None' : 'All',
      pickAll: () => this.setState({ picking: { node: nodeId, ids: picked.length === shown.length ? [] : shown.map((e) => e.id) } }),
      pickMoveLabel: picked.length ? `Move ${picked.length}…` : 'Move…',
      pickMoveDisabled: !picked.length,
      pickMove: () => this.openMoveMany(nodeId, picked),
      pickStop: () => this.setState({ picking: null }),
      mvWhat: !open ? '' : f.many ? f.entryName : `the entry “${f.entryName}”`,
      mvOne: open && !f.many,
      mvMany: open && !!f.many,
      mvNames: open && f.many ? f.many.map((e) => ({ name: e.name })) : [],
      mvFrom: open ? this.labelOf(f.node) : '',
      mvTo: open ? f.to : '',
      mvOpts: opts,
      onMvTo: (ev) => this.setMoveForm({ to: ev.target.value }),
      mvErrShow: !!err,
      mvErr: err,
      mvSaveDisabled: !open || !!f.busy || !opts.some((o) => o.id === f.to),
      mvSaveLabel: open && f.busy ? 'Moving…' : open && f.many ? `Move ${f.entryName}` : 'Move entry',
      saveMoveForm: () => this.saveMove(),
      cancelMoveDlg: () => this.closeMoveDlg(),
    };
  },
};
