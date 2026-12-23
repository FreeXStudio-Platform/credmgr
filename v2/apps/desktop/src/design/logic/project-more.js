/* Project options › More options: what is done to a project once in a while (register F35).
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.

     Work folders            node.set_workdirs   {node, workdirs}   the whole list; no answer of the broker's tells the present one, and the dialog says so
     Parent project          node.reparent       {node, newParent}  Touch ID; a tree is two levels deep
     Own second factor       node.gate_enroll_*  the vault's own dialog (dlg-gate.html, settings.js), for one project
                             node.gate_verify + node.gate_remove    the project's own code, then Touch ID
     New key                 node.rekey          {node}             a fresh code when two-factor login is on, and Touch ID

   Each has its own button and is sent by that press alone: the dialog's Save is for the options above.  A typed code goes with the dialog. */

import { errorCode, write } from "../../vault/index";
import { cleanFactor, factorReady } from "./gates.js";

const EMPTY = { node: '', folders: '', parent: '', busy: '', gateAsk: false, code: '', keyAsk: false, note: '' };
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/** Where a project can go: the top level, or under a top-level project when it has no sub-projects of its own.  Not where it is.  Pure. */
export function parentTargets(nodes, id){
  const all = nodes || [], n = all.find((x) => x.id === id);
  if(!n) return [];
  const hasChildren = all.some((x) => x.parentId === id);
  return all.filter((x) => x.id !== id && x.id !== n.parentId && (x.kind === 'global' || (x.depth === 1 && x.kind !== 'orphan' && !hasChildren)))
    .map((x) => ({ id: x.id, label: x.kind === 'global' ? 'none (top level)' : x.label }));
}

export const projectMoreMethods = {
  setMoreForm(patch){ this.setState((st) => (st.noMore ? { noMore: { ...st.noMore, ...patch } } : null)); },
  /** A half-typed code must not outlive its dialog.  (Not while the second-factor prompt the broker asked for is over it.) */
  scheduleMoreWipe(){
    const d = this.state.dialog;
    if(this._nmWipeQueued || !this.state.noMore || d === 'nodeOpts' || d === 'tf' || d === 'confirm') return;
    this._nmWipeQueued = true;
    queueMicrotask(() => { this._nmWipeQueued = false; const now = this.state.dialog; if(this._mounted && this.state.noMore && now !== 'nodeOpts' && now !== 'tf' && now !== 'confirm') this.setState({ noMore: null }); });
  },
  /**
   * One of the four, by its button.  Only the broker call is inside the try; what it answers is said in the dialog, which stays open.  An answer
   * that arrives when the form is another project's, or gone, is not written into it; one that outlived its login is dropped.
   */
  async runMore(what, op, call, said){
    const f = this.state.noMore, node = (this.state.nodeOpts || {}).node;
    if(!f || !node || f.busy || this._nmBusy) return;
    this._nmBusy = true;
    const epoch = this.model.epoch;
    const mine = () => !!this.state.noMore && this.state.noMore.node === node;
    this.setState((st) => ({ noMore: { ...st.noMore, busy: what, note: '' }, fieldErrors: { ...(st.fieldErrors || {}), nodeMore: '' } }));
    let r;
    try{ r = await call(node); }
    catch(e){
      if(this.model.epoch !== epoch) return;
      if(!mine()){ this.routeError(e, { op, node }); return; }
      this.setMoreForm({ busy: '', code: '' });
      this.routeError(e, { op, node, field: 'nodeMore', inlineRendered: true });
      if(what === 'gate' && errorCode(e) === 'malformed_request') this.setState((st) => ({ fieldErrors: { ...(st.fieldErrors || {}), nodeMore: 'This project has no second factor of its own.' } }));
      return;
    }finally{ this._nmBusy = false; }
    if(this.model.epoch !== epoch) return;
    if(!mine()){ if(r && r.readbackError) this.savedButNotRefreshed(r.readbackError, said(r)); return; }
    this.setMoreForm({ busy: '', code: '', gateAsk: false, keyAsk: false, parent: '', note: said(r) });
    if(r && r.readbackError) this.savedButNotRefreshed(r.readbackError, said(r));
  },

  rvProjectMore(c){
    const { s } = c;
    this.scheduleMoreWipe();
    const no = s.nodeOpts, f = s.noMore, open = !!(f && no && f.node === no.node && s.dialog === 'nodeOpts');
    const x = open ? f : EMPTY;
    const err = open ? ((s.fieldErrors || {}).nodeMore || '') : '';
    const targets = open ? parentTargets(this.vault.nodes, no.node) : [];
    const parent = targets.some((t) => t.id === x.parent) ? x.parent : '';
    const folders = x.folders.split(/\r\n|\r|\n/).map((l) => l.trim()).filter(Boolean);
    return {
      noMoreOpen: open,
      noMoreLabel: open ? 'Fewer options' : 'More options',
      noMoreToggle: () => this.setState((st) => ({ noMore: open ? null : { ...EMPTY, node: no.node }, fieldErrors: { ...(st.fieldErrors || {}), nodeMore: '' } })),
      nmBusy: !!x.busy,
      nmFolders: x.folders,
      onNmFolders: (ev) => this.setMoreForm({ folders: ev.target.value, note: '' }),
      nmFoldersLabel: folders.length ? 'Replace folders' : 'Clear folders',
      nmFoldersGo: () => this.runMore('folders', 'node.set_workdirs', (node) => write.setWorkFolders(this.model, node, folders), (r) => (r.length ? 'Work folders now: ' + r.join(', ') : 'This project has no work folders now.')),
      nmParentShow: targets.length > 0,
      nmParent: parent,
      nmParentOpts: [{ id: '', label: 'choose…' }, ...targets],
      onNmParent: (ev) => this.setMoreForm({ parent: ev.target.value, note: '' }),
      nmParentDisabled: !!x.busy || !parent,
      nmParentGo: () => this.runMore('parent', 'node.reparent', (node) => write.reparentNode(this.model, node, parent), () => 'Moved ' + (parent === 'global' ? 'to the top level.' : `under ${this.labelOf(parent)}.`)),
      nmGateSet: () => this.openNodeGate(no.node),
      nmGateAsk: () => this.setMoreForm({ gateAsk: !x.gateAsk, code: '', note: '' }),
      nmGateOpen: !!x.gateAsk,
      nmCode: x.code,
      onNmCode: (ev) => this.setMoreForm({ code: cleanFactor(ev.target.value) }),
      nmGateRemoveDisabled: !!x.busy || !factorReady(x.code),
      nmGateRemove: () => this.runMore('gate', 'node.gate_remove', (node) => write.removeNodeGate(this.model, node, x.code), () => 'This project’s own second factor is removed.'),
      nmKeyText: x.keyAsk ? 'Everything in this project is sealed again. Asks for Touch ID, and a code when two-factor login is on.' : 'if you think the old one was exposed',
      nmKeyLabel: x.busy === 'key' ? 'Working…' : x.keyAsk ? 'Make it now' : 'New key…',
      nmKeyGo: () => (x.keyAsk ? this.runMore('key', 'node.rekey', (node) => write.rekeyNode(this.model, node), (r) => `New key made. ${plural(r.entries, 'entry', 'entries')} sealed again.`) : this.setMoreForm({ keyAsk: true, note: '' })),
      nmErrShow: !!err,
      nmErr: err,
      nmNoteShow: !!x.note,
      nmNote: x.note,
    };
  },
};
