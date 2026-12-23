/* The entries' part of Check-up (part C, checkup.js): the doctor's scan (ADR-161: `vault.doctor_scan`) and what can be done about each finding.
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.

   What this file does with the broker, and nothing else:
     vault.doctor_scan   {}   the last part of a check-up; a read — names, ids and reasons come back, never a value
     vault.doctor_apply  {moves}   ADR-169: "Apply all moves", after a confirm that lists every move; `moves` is the report's own move
                         proposals, sent exactly as the scan carried them (entry, from, to, generation), so what the person confirmed is
                         what the broker checks and what the one Touch ID proof signs.  Its answer carries the moves that put everything
                         back; "Undo these moves" sends those, until the vault locks
     entry.tag_set       "Group as one wallet": the same tag on every entry that shares a seed
     agent.token_revoke  an agent token nobody used
   A finding whose proposal is a move ("Move to <project>") opens the entry inspector's own Move dialog (move.js, ADR-158) with that
   project chosen; the dialog's Move button is the only thing that changes the vault, one entry at a time, with its own second factor
   and Touch ID.  After a move from here the scan runs again, so the list shows what is left.  Nothing of a report is kept: it lives
   in the `tidy` state key and goes when the vault locks.

   ADR-168: a finding about copies (or near-identical names) inside ONE node also offers
     merge.apply     {node, keep, drop, generation}   "Merge": keeps the oldest entry (lowest reference, the broker's own rule), the others'
                                                       names become its aliases; a fresh second factor is asked for by the broker
     merge.dismiss   {node, key}                      "Dismiss": the node remembers the group; the scan and merge suggestions leave it out
     merge.undismiss {node, key}                      "Put back", under Show dismissed (ADR-192)
   and the scan runs again after either. */

import { admin, errorCode, write } from "../../vault/index";

/** True only in a development or test build, which may run on the in-memory example vault with no broker. Folds to `false` in a release build. */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';
const NEEDS_APP = 'The check of your entries needs the CredMgr app: this page has no broker to ask.';
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || one + 's')}`;
const pad = (n) => String(n).padStart(2, '0');
const fmtDate = (ts) => { const d = new Date(ts * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };

/** The groups, in the broker's order, with the words the screen uses for each.  `info` sits behind "More suggestions" (docs/25). */
export const TIDY_KINDS = [
  { kind: 'duplicate_value', severity: 'warn', title: 'Shared values', hint: 'These entries hold the same value.' },
  { kind: 'same_seed', severity: 'info', title: 'One wallet, several entries', hint: 'These addresses come from the same seed.' },
  { kind: 'misfiled', severity: 'warn', title: 'Misfiled', hint: 'In Global, which every project and agent reads, but named for one project.' },
  { kind: 'similar_names', severity: 'info', title: 'Near-identical names', hint: 'One letter or separator apart.' },
  { kind: 'weak', severity: 'warn', title: 'Weak passwords', hint: 'Short, few kinds of character, or a common pattern.' },
  { kind: 'mistyped', severity: 'info', title: 'Mistyped values', hint: 'Stored as something they are not.' },
  { kind: 'placeholder', severity: 'warn', title: 'Placeholders', hint: 'The value looks like an example, not a real one.' },
  { kind: 'note_as_secret', severity: 'info', title: 'Notes stored as secrets', hint: 'Plain sentences. They could go in the note.' },
  { kind: 'empty', severity: 'warn', title: 'Empty entries', hint: 'They hold no value.' },
  { kind: 'incomplete_wallet', severity: 'info', title: 'Incomplete wallets', hint: 'An address without its key, or a key without its address.' },
  { kind: 'expired', severity: 'error', title: 'Expired', hint: 'Past their expiry date.' },
  { kind: 'expiring', severity: 'warn', title: 'Expiring soon', hint: 'Expire within the window.' },
  { kind: 'stale', severity: 'info', title: 'Not rotated for a long time', hint: 'Older than the window.' },
  { kind: 'never_used', severity: 'info', title: 'Never used', hint: 'No use in the log this computer keeps.' },
  { kind: 'unused_agent_token', severity: 'warn', title: 'Agent tokens nobody uses', hint: 'Revoke one and its agent loses access.' },
  { kind: 'undescribed', severity: 'info', title: 'No description', hint: 'A description helps you and your agents pick the right entry.' },
];

const REASONS = {
  short: 'short', few_character_kinds: 'few kinds of character', common_pattern: 'a common pattern',
  otpauth_uri: 'a whole otpauth:// link stored as a password; store it as a 2FA code instead',
  live_key_in_test: 'a live key in a test project', test_key_in_live: 'a test key in a live project',
  no_key: 'the key is missing', no_address: 'the address is missing',
};
const SKIPS = { locked: 'locked', second_factor: 'needs its second factor', not_listed: 'not listed for you', about_unreadable: 'cannot be read' };

/** What one finding says, in words, from the broker's own fields.  Pure. */
export function tidyLine(f){
  const who = (e) => `${e.nodeLabel || e.node} · ${e.name}`;
  const es = (f.entries || []).map(who);
  switch(f.kind){
    case 'duplicate_value': return `${es.join(', ')}${f.match === 'probable' ? ' (equal once spaces and the address’s case are ignored)' : ''}`;
    case 'similar_names': return es.join(' and ');
    case 'weak': return `${es[0]} · ${f.fieldLabel || 'field'}: ${(f.reasons || []).map((r) => REASONS[r] || r).join(', ')}`;
    case 'mistyped': return `${es[0]} · ${f.fieldLabel || 'field'}: ${REASONS[f.reason] || f.reason}`;
    case 'expired': return `${es[0]} · expired ${fmtDate(f.expiresAt)}${f.source === 'jwt' ? ' (the token’s own date)' : ''}`;
    case 'expiring': return `${es[0]} · expires ${fmtDate(f.expiresAt)}${f.source === 'jwt' ? ' (the token’s own date)' : ''}`;
    case 'stale': return `${es[0]} · last ${f.basis === 'rotated' ? 'rotated' : 'changed'} ${fmtDate(f.lastChanged)}`;
    case 'placeholder': case 'note_as_secret': return `${es[0]} · ${f.fieldLabel || 'field'}`;
    case 'incomplete_wallet': return `${es[0]} · ${REASONS[f.reason] || f.reason}`;
    case 'never_used': return `${es[0]}${f.since ? ` · since ${fmtDate(f.since)}` : ''}`;
    case 'undescribed': return `${f.nodeLabel || f.node} · ${plural(f.count || 0, 'entry', 'entries')}`; // the list is cut, the count is not
    case 'unused_agent_token': return f.token ? `${f.token.label} · ${f.token.nodeLabel || f.token.node} · ${f.token.lastUsedAt ? `last used ${fmtDate(f.token.lastUsedAt)}` : 'never used'}` : 'an agent token';
    default: return es.join(', ');
  }
}

/** The key a group inside one project is dismissed under (its entry ids sorted and joined, as the broker keys it), or `null`.  Pure. */
export function tidyDismissPlan(f){
  const es = ((f && f.entries) || []).filter((e) => e && typeof e.entry === 'string');
  if(es.length < 2 || f.kind === 'undescribed' || es.some((e) => e.node !== es[0].node)) return null;
  return { node: es[0].node, key: es.map((e) => e.entry).sort().join('+') };
}

/** The tag that groups a wallet's entries: from the shortest name, inside the broker's tag rules.  Pure. */
export function walletTag(f){
  const name = f.entries.map((e) => e.name).sort((a, b) => a.length - b.length || (a < b ? -1 : 1))[0] || '';
  return `wallet:${Array.from(name.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '')).slice(0, 25).join('') || 'one'}`;
}

/** What an undo cannot bring back, from the answer the moves got; '' when nothing was lost.  Pure. */
export function undoLoss(r){
  let grants = 0, history = 0;
  for(const m of (r && r.applied) || []){ grants += Array.isArray(m.grantsRevoked) ? m.grantsRevoked.length : 0; history += typeof m.historyDropped === 'number' ? m.historyDropped : 0; }
  const lost = [grants ? plural(grants, 'grant') : '', history ? plural(history, 'earlier value') : ''].filter(Boolean);
  return lost.length ? `${lost.join(' and ')} will not come back.` : '';
}

/**
 * The merge a finding allows (ADR-168), or `null`: a `merge` / `rename_or_merge` proposal whose entries all sit in one node.  `keep` is the
 * oldest entry (the lowest reference), `key` the group's entry ids sorted and joined with `+`, exactly as `merge.suggestions` keys it.  Pure.
 */
export function tidyMergePlan(f){
  const p = (f && f.proposal) || {};
  if(p.action !== 'merge' && p.action !== 'rename_or_merge') return null;
  const es = (f.entries || []).filter((e) => e && typeof e.entry === 'string');
  if(es.length < 2 || es.some((e) => e.node !== es[0].node)) return null;
  const keep = es.slice().sort((a, b) => (a.ref - b.ref) || (a.entry < b.entry ? -1 : 1))[0];
  return {
    node: keep.node,
    keep: keep.entry,
    keepName: keep.name,
    drop: es.filter((e) => e.entry !== keep.entry).map((e) => e.entry),
    key: es.map((e) => e.entry).sort().join('+'),
  };
}

/** What a finding proposes, in words, when it is not a move the app applies.  Pure. */
export function tidyAdvice(f){
  const p = f.proposal || {};
  switch(p.action){
    case 'merge': return 'Keep one entry; give it the other names as aliases.';
    case 'remove_copies': return `The copy in ${p.keep ? p.keep.node : 'the parent'} already reaches the others: remove the rest.`;
    case 'share': return 'In different projects: keep it in one and grant the others, or use a shared project.';
    case 'rename_or_merge': return 'Rename one, or merge them.';
    case 'move_to_parent': return 'Move one copy up, where both projects read it; then remove the other.';
    case 'move_to_project': return 'Move it to the project its name is for.';
    default: return '';
  }
}

/**
 * ADR-169: the plan "Apply all moves" sends — every move proposal of the report, in the report's order, each with the moved entry's
 * name and the two projects' labels for the confirm list.  `move` is the proposal's own `{node, entry, to, generation}`, untouched.  Pure.
 */
export function tidyPlan(report){
  const out = [];
  for(const f of (report && report.findings) || []){
    const p = f.proposal || {};
    if(p.op !== 'entry.move' || !p.move) continue;
    const en = (f.entries || []).find((e) => e.entry === p.move.entry && e.node === p.move.node);
    out.push({ move: { node: p.move.node, entry: p.move.entry, to: p.move.to, generation: p.move.generation },
      name: en ? en.name : p.move.entry, fromLabel: en && en.nodeLabel ? en.nodeLabel : p.move.node, toLabel: p.toLabel || p.move.to });
  }
  return out;
}

/** The message after a plan was applied, from the broker's answer.  Pure. */
export function tidyAppliedText(plan, r){
  const n = Array.isArray(r && r.applied) ? r.applied.length : 0;
  if(r && r.complete) return `Moved ${plural(n, 'entry', 'entries')} as planned.`;
  const at = r && r.stopped ? r.stopped.index : n;
  const name = plan[at] ? `“${plan[at].name}”` : 'the next entry';
  const left = r && typeof r.notApplied === 'number' ? r.notApplied : plan.length - n;
  return `Moved ${plural(n, 'entry', 'entries')}, then stopped at ${name}${r && r.stopped && r.stopped.code ? ` (${r.stopped.code})` : ''}: ${left} ${left === 1 ? 'move was' : 'moves were'} not made. The moves made stand; the list is read again.`;
}

/**
 * The moves of an undo that stopped part-way and were not made (the broker stops at the first that fails), each at the generation the moves
 * before it left its project at, so that they can be sent again.  Pure.
 */
export function undoLeft(moves, r){
  const done = Array.isArray(r && r.applied) ? r.applied : [];
  const at = new Map();
  for(const d of done) for(const [node, generation] of [[d.from, d.generation], [d.node, d.toGeneration]]) if(node && typeof generation === 'number') at.set(node, generation);
  return moves.slice(done.length).map((m) => (at.has(m.node) ? { ...m, generation: at.get(m.node) } : m));
}

export const tidyMethods = {
  openTidy(){
    this.openCheckup();
  },
  /** One broker read.  A refusal is routed like any other (the owner's login only; an agent never reaches this screen). */
  async runTidy(fresh){
    if(this._tidyBusy) return;
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.setState({ tidy: { state: 'error', report: null, error: NEEDS_APP } }); return; }
    this._tidyBusy = true;
    this.setState((st) => ({ tidy: { ...(st.tidy || {}), state: 'loading', error: '' } }));
    try{
      const showDismissed = !!this.state.tidyShowDismissed;
      const report = await admin.doctorScan({ ...(showDismissed ? { includeDismissed: true } : {}), ...(fresh === true ? { fresh: true } : {}) });
      this.setState({ tidy: { state: 'ready', report, error: '' } });
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'vault.doctor_scan', inlineRendered: true });
      const error = code === 'rate_limited' ? 'A scan is already running. Try again in a few seconds.' : 'The scan could not run' + (code ? ` (${code})` : '') + '. Nothing was changed.';
      this.setState({ tidy: { state: 'error', report: null, error } });
    }finally{
      this._tidyBusy = false;
    }
  },
  /** "Merge" (ADR-168): one `merge.apply`; a refusal (a missing second factor among them) is routed like any write; the scan runs again. */
  async tidyMerge(f){
    const plan = tidyMergePlan(f);
    if(!plan || this._tidyActBusy) return;
    this._tidyActBusy = true;
    this.setState({ tidyActErr: '' });
    try{
      const r = await write.mergeApply(this.model, plan.node, plan.keep, plan.drop);
      if(r.readbackError) this.savedButNotRefreshed(r.readbackError, `Merged into “${plan.keepName}”.`);
      else if(r.aboutNotMerged) this.notify('warn', `Merged into “${plan.keepName}”. The descriptions and notes of the others could not be carried over.`);
      this._tidyActBusy = false;
      this.runTidy();
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'merge.apply', node: plan.node, inlineRendered: true });
      const text = code === 'two_factor_required' ? 'Merging needs your second factor: give a code, then press Merge again. Nothing was changed.'
        : code === 'conflict' ? 'The project changed since the scan; scan again. Nothing was changed.'
        : 'The merge could not run' + (code ? ` (${code})` : '') + '. Nothing was changed.';
      this.setState({ tidyActErr: text });
    }finally{
      this._tidyActBusy = false;
    }
  },
  /** "Dismiss" (ADR-168): one `merge.dismiss`, so merge suggestions leave this group out; the scan runs again. */
  async tidyDismiss(f){
    const plan = tidyDismissPlan(f);
    if(!plan || this._tidyActBusy) return;
    this._tidyActBusy = true;
    this.setState({ tidyActErr: '' });
    try{
      await write.mergeDismiss(this.model, plan.node, plan.key);
      this._tidyActBusy = false;
      this.runTidy();
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'merge.dismiss', node: plan.node, inlineRendered: true });
      this.setState({ tidyActErr: 'The suggestion could not be dismissed' + (code ? ` (${code})` : '') + '.' });
    }finally{
      this._tidyActBusy = false;
    }
  },
  /** "Put back" (ADR-192): one `merge.undismiss`; the scan runs again. */
  async tidyRestore(f){
    const plan = tidyDismissPlan(f);
    if(!plan || this._tidyActBusy) return;
    this._tidyActBusy = true;
    this.setState({ tidyActErr: '' });
    try{
      await write.mergeUndismiss(this.model, plan.node, plan.key);
      this._tidyActBusy = false;
      this.runTidy();
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'merge.undismiss', node: plan.node, inlineRendered: true });
      this.setState({ tidyActErr: 'The suggestion could not be put back' + (code ? ` (${code})` : '') + '.' });
    }finally{
      this._tidyActBusy = false;
    }
  },
  /** Show or leave out the groups the person dismissed; the scan runs again. */
  toggleTidyDismissed(){
    if(this._tidyBusy) return;
    this.setState((st) => ({ tidyShowDismissed: !st.tidyShowDismissed }), () => this.runTidy());
  },
  /** "Move to <project>": the inspector's Move dialog, the proposal's destination chosen; the scan runs again after the move. */
  tidyMove(f){
    const m = f && f.proposal && f.proposal.op === 'entry.move' ? f.proposal.move : null;
    if(!m) return;
    const en = (f.entries || []).find((e) => e.entry === m.entry && e.node === m.node);
    if(!en) return;
    this.openMoveDlg(m.node, { id: m.entry, name: en.name }, { to: m.to, origin: 'tidy' });
  },

  /** Leave the check-up for the entry (or the project) a finding is about. */
  tidyOpen(node, entry){
    this.setState({ overlay: null }, () => { this.select(node); if(entry) this.setState({ openEntry: entry }); });
  },
  /** "Group as one wallet": one tag on every entry of the seed, added to the tags each already has. */
  async tidyWallet(f){
    if(this._tidyActBusy) return;
    this._tidyActBusy = true;
    this.setState({ tidyActErr: '' });
    const tag = walletTag(f);
    let done = 0, stale = null;
    try{
      for(const e of f.entries){
        const en = ((this.vault.entries || {})[e.node] || []).find((x) => x.id === e.entry);
        const tags = en && Array.isArray(en.tags) ? en.tags : [];
        if(!tags.includes(tag)){ const r = await write.setTags(this.model, e.node, e.entry, [...tags, tag]); stale = r.readbackError || stale; }
        done++;
      }
      if(stale) this.savedButNotRefreshed(stale, `Tagged ${tag}.`); else this.notify('success', `${plural(done, 'entry', 'entries')} tagged ${tag}.`);
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'entry.tag_set', inlineRendered: true });
      this.setState({ tidyActErr: `Tagged ${done} of ${f.entries.length}, then stopped${code ? ` (${code})` : ''}.` });
    }finally{
      this._tidyActBusy = false;
    }
    this.runTidy();
  },
  /** An agent token nobody used: the same revoke as Settings › Agents, which says how it went. */
  async tidyRevoke(id){
    if(this._tidyActBusy) return;
    this._tidyActBusy = true;
    try{ await this.revokeAgentToken(id); }finally{ this._tidyActBusy = false; }
    this.runTidy();
  },
  /** The moves just made, sent back.  The plan is the broker's own; `conflict` means a project changed since, and nothing moved. */
  async undoTidyMoves(){
    const u = this.state.tidyUndo;
    if(!u || u.busy || this._tidyApplying) return;
    this._tidyApplying = true;
    this.setState({ tidyUndo: { ...u, busy: true, error: '' } });
    let r;
    try{
      r = await write.applyDoctorPlan(this.model, u.moves, 'undo of the moves just made');
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'vault.doctor_apply', inlineRendered: true });
      this.setState((st) => (st.tidyUndo ? { tidyUndo: code === 'conflict' || code === 'not_found'
        ? { ...st.tidyUndo, busy: false, moves: [], error: 'A project changed since those moves, so they cannot be undone in one step. Nothing was moved. Check again to see where things stand.' }
        : { ...st.tidyUndo, busy: false, error: 'The moves could not be undone' + (code ? ` (${code})` : '') + '. Nothing was moved.' } } : null));
      return;
    }finally{
      this._tidyApplying = false;
    }
    const n = Array.isArray(r.applied) ? r.applied.length : 0;
    const left = r.complete ? [] : undoLeft(u.moves, r);
    const text = r.complete ? `${plural(n, 'entry', 'entries')} moved back.` : `${plural(n, 'entry', 'entries')} moved back, then it stopped${r.stopped && r.stopped.code ? ` (${r.stopped.code})` : ''}: ${plural(left.length, 'entry is', 'entries are')} still to be moved back.`;
    // What was not moved stays offered; a lock while the call ran has already taken the plan away.
    this.setState((st) => (st.tidyUndo ? { tidyUndo: left.length ? { ...st.tidyUndo, moves: left, count: left.length, busy: false, error: text } : null } : null));
    if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text);
    else this.notify(r.complete ? 'success' : 'warn', text);
    this.runTidy();
  },

  /** ADR-169: "Apply all moves" opens the confirm list; nothing is sent until its Apply button. */
  openTidyApply(){
    const t = this.state.tidy;
    if(!t || t.state !== 'ready' || !tidyPlan(t.report).length) return;
    this.setState((st) => ({ tidy: { ...st.tidy, apply: { open: true, busy: false, error: '' } } }));
  },
  cancelTidyApply(){
    this.setState((st) => (st.tidy ? { tidy: { ...st.tidy, apply: null } } : null));
  },
  /**
   * One broker call with the plan the confirm list showed.  Only that call is inside the try: once the broker has moved anything, nothing
   * after it may read as "Nothing was moved".  A refusal before any move is said in the confirm list; after the call the scan runs again.
   */
  async applyTidyPlan(){
    const t = this.state.tidy;
    if(!t || t.state !== 'ready' || !t.apply || t.apply.busy || this._tidyApplying) return;
    const plan = tidyPlan(t.report);
    if(!plan.length) return;
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.notify('info', NEEDS_APP); return; }
    this._tidyApplying = true;
    this.setState((st) => ({ tidy: { ...st.tidy, apply: { ...st.tidy.apply, busy: true, error: '' } } }));
    let r;
    try{
      r = await write.applyDoctorPlan(this.model, plan.map((p) => p.move));
    }catch(e){
      const code = errorCode(e);
      this.routeError(e, { op: 'vault.doctor_apply', inlineRendered: true });
      const error = code === 'conflict' || code === 'not_found'
        ? 'The vault changed since this scan. Scan again, then apply. Nothing was moved.'
        : code === 'entry_exists'
          ? 'One of these moves would give a project two entries with the same name. Rename one first. Nothing was moved.'
          : 'The moves could not be applied' + (code ? ` (${code})` : '') + '. Nothing was moved.';
      this.setState((st) => (st.tidy ? { tidy: { ...st.tidy, apply: { open: true, busy: false, error } } } : null));
      return;
    }finally{
      this._tidyApplying = false;
    }
    const back = r.undo && Array.isArray(r.undo.moves) ? r.undo.moves : [];
    this.setState((st) => (st.tidy ? { tidy: { ...st.tidy, apply: null }, tidyUndo: back.length ? { moves: back, count: back.length, loss: undoLoss(r), busy: false, error: '' } : null } : null));
    const text = tidyAppliedText(plan, r);
    if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text);
    else this.notify(r.complete ? 'success' : 'warn', text);
    this.runTidy();
  },

  /** What checkup.js counts in its answer line: this part's findings by weight, and whether part of the vault was not read. */
  tidyCounts(){
    const t = this.state.tidy, r = t && t.state === 'ready' ? t.report : null;
    const live = r ? (r.findings || []).filter((f) => !f.dismissed) : [];
    const sev = (f) => (TIDY_KINDS.find((k) => k.kind === f.kind) || { severity: 'info' }).severity;
    return { urgentCount: live.filter((f) => sev(f) !== 'info').length, moreCount: live.filter((f) => sev(f) === 'info').length, partial: !!(r && ((r.skipped || []).length || r.truncated)) };
  },

  rvTidy(c){
    const { s } = c;
    const t = s.tidy || null;
    const open = s.overlay === 'tidy';
    const r = t && t.state === 'ready' ? t.report : null;
    const groupsOf = (kinds, dismissed) => !open || !r ? [] : kinds.map((k) => {
      const rows = (r.findings || []).filter((f) => f.kind === k.kind && !!f.dismissed === dismissed).map((f, i) => {
        const p = f.proposal || {};
        const canMove = p.op === 'entry.move' && !!p.move;
        const merge = tidyMergePlan(f), dismiss = tidyDismissPlan(f);
        const first = (f.entries || [])[0];
        const grouped = f.kind === 'same_seed' && Array.isArray(f.sharedTags) && f.sharedTags.length > 0;
        const act = f.dismissed ? null
          : f.kind === 'same_seed' && !grouped ? { label: 'Group as one wallet', go: () => this.tidyWallet(f) }
          : f.kind === 'unused_agent_token' && f.token ? { label: 'Revoke', go: () => this.tidyRevoke(f.token.id) }
          : f.kind === 'undescribed' ? { label: 'Open project', go: () => this.tidyOpen(f.node, null) }
          : !canMove && !merge && first ? { label: 'Open', go: () => this.tidyOpen(first.node, first.entry) } : null;
        return {
          actShow: !!act,
          actLabel: act ? act.label : '',
          actAria: act ? `${act.label}: ${tidyLine(f)}` : '',
          act: act ? act.go : () => {},
          dismissShow: !!dismiss && !f.dismissed,
          key: `${k.kind}-${i}`,
          text: tidyLine(f),
          advice: f.dismissed ? 'You dismissed this one.' : canMove ? '' : grouped ? `Grouped as ${f.sharedTags.join(', ')}.` : tidyAdvice(f),
          adviceShow: !!f.dismissed || grouped || (!canMove && !!tidyAdvice(f)),
          moveShow: canMove,
          moveLabel: canMove ? `Move to ${p.toLabel || p.to}` : '',
          move: () => this.tidyMove(f),
          mergeShow: !!merge && !f.dismissed,
          restoreShow: !!dismiss && !!f.dismissed,
          restore: () => this.tidyRestore(f),
          mergeLabel: merge ? `Merge into ${merge.keepName}` : '',
          merge: () => this.tidyMerge(f),
          dismiss: () => this.tidyDismiss(f),
        };
      });
      return { kind: k.kind, title: `${k.title} · ${rows.length}`, hint: k.hint, rows, show: rows.length > 0 };
    }).filter((g) => g.show);
    const groups = groupsOf(TIDY_KINDS.filter((k) => k.severity !== 'info'), false);
    const undo = s.tidyUndo;
    const skipped = r ? (r.skipped || []).map((x) => ({ text: `${x.nodeLabel || x.node}: ${x.what === 'values' ? 'values not compared' : x.what === 'descriptions' ? 'descriptions not read' : 'not read'} (${SKIPS[x.reason] || x.reason})` })) : [];
    const plan = r ? tidyPlan(r) : [];
    const apply = t && t.apply ? t.apply : null;
    const summary = r
      ? `${plural(r.entriesScanned, 'entry', 'entries')} in ${plural(r.nodesScanned, 'project')}, ${plural(r.valuesChecked, 'value')} compared`
      : '';
    return {
      ovTidy: open,
      openTidy: () => this.openTidy(),
      tidyBusy: !!(t && t.state === 'loading'),
      tidySummary: summary,
      tidySummaryShow: !!r,
      tidyDismissedShow: !!(r && r.dismissed),
      tidyDismissedLabel: s.tidyShowDismissed ? 'Hide dismissed' : `Dismissed (${r && r.dismissed})`,
      tidyDismissedOpen: !!s.tidyShowDismissed,
      tidyDismissedExpanded: s.tidyShowDismissed ? 'true' : 'false',
      tidyDismissedGroups: s.tidyShowDismissed ? groupsOf(TIDY_KINDS, true) : [],
      tidyRestoreAll: () => this.restoreAllDismissed(),
      toggleTidyDismissed: () => this.toggleTidyDismissed(),
      tidyGroups: groups,
      tidyMoreGroups: groupsOf(TIDY_KINDS.filter((k) => k.severity === 'info'), false),
      tidyUndoShow: open && !!undo,
      tidyUndoText: undo ? (undo.error || `${plural(undo.count, 'entry was', 'entries were')} moved. ${undo.loss}`) : '',
      tidyUndoTone: undo && undo.error ? 'var(--danger-fg)' : 'var(--bone)',
      tidyUndoCan: !!(undo && undo.moves.length),
      tidyUndoBusy: !!(undo && undo.busy),
      tidyUndoLabel: undo && undo.busy ? 'Undoing…' : 'Undo these moves',
      tidyUndoGo: () => this.undoTidyMoves(),
      tidyUndoClose: () => this.setState({ tidyUndo: null }),
      tidySkipped: skipped,
      tidySkippedShow: skipped.length > 0,
      tidyTruncated: !!(r && r.truncated),
      tidyActErrShow: !!s.tidyActErr,
      tidyActErr: s.tidyActErr || '',
      tidyErrShow: !!(t && t.state === 'error'),
      tidyErr: t && t.state === 'error' ? t.error : '',
      // ADR-169: apply every move of the plan, after a confirm that lists each one.
      tidyApplyShow: open && plan.length > 0,
      tidyApplyLabel: `Apply all moves (${plan.length})`,
      openTidyApply: () => this.openTidyApply(),
      tidyApplyOpen: open && !!(apply && apply.open) && plan.length > 0,
      tidyApplyRows: plan.map((p, i) => ({ key: `${p.move.node}-${p.move.entry}`, text: `${i + 1}. ${p.name}: ${p.fromLabel} → ${p.toLabel}` })),
      tidyApplyTitle: `Apply ${plural(plan.length, 'move')}?`,
      tidyApplyBusy: !!(apply && apply.busy),
      tidyApplyGo: () => this.applyTidyPlan(),
      tidyApplyGoLabel: apply && apply.busy ? 'Moving…' : `Apply ${plural(plan.length, 'move')}`,
      tidyApplyCancel: () => this.cancelTidyApply(),
      tidyApplyErrShow: !!(apply && apply.error),
      tidyApplyErr: apply && apply.error ? apply.error : '',
    };
  },
};
