/* Settings › Backup › Check-up: one button for "is everything all right?" (docs/25 §7, ADR-194).
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.

   Three parts run in turn, and each shows its answer as it arrives; one that fails does not stop the others:
     A  install_check (the shell)                this installation: programs, background service, file permissions, leftovers, disk
     B  maintenance.doctor {apply:false}         the vault's files, and how old the newest backup is
     C  vault.doctor_scan (tidy.js)              the entries
   A check changes nothing.  What changes something is a button of its own:
     maintenance.doctor {apply:true} and install_check {repair:"permissions"}   "Fix what is safe", after its list
     install_check {repair:"leftovers"}                                         "Remove leftovers", after its warning
     maintenance.doctor {setAsideMemory, apply:true}                            "Set aside…", after its warning
     maintenance.backup_check {passphrase}                                      "Test a backup…"
     merge.restore_all {node}                                                   "Put all back", under Dismissed
   A part that could not be looked at is named as not checked; it is never counted as in order.  The answers live in state only and go when
   the vault locks. */

import { admin, errorCode, write } from "../../vault/index";

/** True only in a development or test build, which may run on the in-memory example vault with no broker. */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';
const DAY = 86400;
/** A backup older than this is worth a word (docs/25). */
export const BACKUP_OLD_DAYS = 30;
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || one + 's')}`;
const WAIT = { state: 'waiting', report: null };

const PART_NAME = { install: 'this installation', doctor: 'the vault’s files', scan: 'the entries' };
/** What the installation check could not look at, by the finding it would have made. */
const INSTALL_NAME = {
  two_commands: 'the command line', version_mismatch: 'the version of the background service', service_stopped: 'the background service',
  service_missing_program: 'the background service', service_slow: 'the speed of the background service', permissions: 'file permissions',
  leftovers: 'leftover files', disk_low: 'free disk space',
};
const INSTALL_WHY = { sandbox: 'not allowed to look', platform: 'not on this system', no_answer: 'no answer', unreadable: 'could not be read' };
const FIX_TEXT = {
  'would-purge-expired-seal': 'remove a sealed project past its seven days', manifest: 'rebuild a project’s list of files',
};

/** What a doctor fix would do, in words where there are some.  Pure. */
export const fixText = (f, label) => `${f.node ? label(f.node) : 'vault'}: ${FIX_TEXT[f.type] || String(f.type).replace(/^would-/, '').replace(/[-_]/g, ' ')}`;

/** The newest backup as a finding, or `null` when it is recent.  `backup` absent: this broker does not say, which is not a finding.  Pure. */
export function backupFinding(backup, nowSecs){
  if(!backup) return null;
  if(!backup.count || typeof backup.newestAt !== 'number') return { id: 'backup_none', severity: 'warn', text: 'There is no backup yet.' };
  const days = Math.floor((nowSecs - backup.newestAt) / DAY);
  return days > BACKUP_OLD_DAYS ? { id: 'backup_old', severity: 'warn', text: `The newest backup is ${days} days old.` } : null;
}

const warningsOf = (r) => (r && Array.isArray(r.warnings) ? r.warnings : []);

/** What a tested backup may be called.  It opened and is complete; it says nothing about signatures or that day's vault passphrase.  Pure. */
export function backupTestText(r, day){
  const which = r.file ? ` (${r.file}${r.createdAt ? ', ' + day(r.createdAt) : ''})` : '';
  if(!r.restorable) return `This backup could not be opened${which}. ${r.problems.length ? r.problems.join('. ') + '.' : 'The passphrase may be wrong, or the file is damaged.'}`;
  return `This backup opens with that passphrase${which}: ${plural(r.projects, 'project')}, ${plural(r.entries, 'entry', 'entries')}.${r.complete ? '' : ' Part of it is missing.'} To use it you also need the vault passphrase you had that day.${warningsOf(r).map((w) => ` Warning: ${w}.`).join('')}`;
}

export const checkupMethods = {
  /** Open the screen and run the three parts, unless an answer from this unlock is still on it. */
  openCheckup(){
    this.setState({ overlay: 'tidy' });
    const c = this.state.checkup;
    if(!c || !c.done) this.runCheckup();
  },
  setCheckup(patch){ this.setState((st) => ({ checkup: { install: WAIT, doctor: WAIT, ...(st.checkup || {}), ...patch } })); },
  async runCheckup(fresh){
    if(this._checking || this._tidyBusy) return;
    this._checking = true;
    const epoch = this.model.epoch;
    this.setState({ checkup: { install: { state: 'loading', report: null }, doctor: WAIT, running: true, done: false, error: '', confirm: null }, tidyActErr: '' });
    try{
      await this.checkInstall();
      if(this.model.epoch !== epoch) return;
      await this.checkVault();
      if(this.model.epoch !== epoch) return;
      await this.runTidy(fresh === true);
    }finally{
      this._checking = false;
      if(this.model.epoch === epoch) this.setCheckup({ running: false, done: true });
    }
  },
  async checkInstall(repair){
    this.setCheckup({ install: { state: 'loading', report: null } });
    try{
      const report = await admin.installCheck(repair);
      this.setCheckup({ install: { state: report ? 'ready' : 'absent', report } });
      return report;
    }catch(e){
      this.setCheckup({ install: { state: 'error', report: null } });
      return null;
    }
  },
  async checkVault(){
    this.setCheckup({ doctor: { state: 'loading', report: null } });
    if(DEMO_BUILD && this.model.kind !== 'bridge'){ this.setCheckup({ doctor: { state: 'absent', report: null } }); return; }
    try{
      const r = await admin.runDoctor(this.model, { apply: false });
      const { readbackError, ...report } = r; // a dry run changes nothing, so nothing was read back
      this.setCheckup({ doctor: { state: 'ready', report } });
    }catch(e){
      this.routeError(e, { op: 'maintenance.doctor', inlineRendered: true });
      this.setCheckup({ doctor: { state: 'error', report: null } });
    }
  },
  checkupError(e, what){
    const code = errorCode(e);
    return `${what} could not be done${code ? ` (${code})` : ''}. ${code === 'node_locked' ? 'Unlock the project first.' : 'Check again to see where things stand.'}`;
  },
  /** One of the confirms the screen asks first: `safe` (both of the next two), `files`, `permissions`, `leftovers`, `aside:<node>`. */
  askCheckup(confirm){ this.setCheckup({ confirm, error: '' }); },
  async confirmCheckup(){
    const c = this.state.checkup, ask = c && c.confirm;
    if(!ask || this._fixing || c.running) return;
    this._fixing = true;
    this.setCheckup({ fixing: true, error: '' });
    try{
      if(ask === 'safe' || ask === 'files' || ask === 'permissions') await this.fixSafe(c, ask);
      else if(ask === 'leftovers'){
        const r = await this.checkInstall('leftovers');
        this.setCheckup({ confirm: null });
        this.sayRepair(r, 'removed');
      }else if(ask.startsWith('aside:')){
        const node = ask.slice(6);
        let r;
        try{ r = await admin.runDoctor(this.model, { apply: true, setAsideMemory: node }); }
        catch(e){ this.routeError(e, { op: 'maintenance.doctor', node, inlineRendered: true }); this.setCheckup({ error: this.checkupError(e, 'Setting the details aside') }); return; }
        this.setCheckup({ confirm: null });
        const text = `The unreadable details of ${this.labelOf(node)} were set aside. The project starts with none.`;
        if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text); else this.notify('success', text);
        await this.checkVault();
      }
    }finally{
      this._fixing = false;
      if(this.state.checkup) this.setCheckup({ fixing: false });
    }
  },
  /** Only what the list showed: the doctor's own fixes, then the file permissions.  Each part is looked at again after it. */
  async fixSafe(c, ask){
    const doctor = ask === 'permissions' ? null : c.doctor.report, perms = ask !== 'files' && !!(c.install.report && c.install.report.findings.some((f) => f.repair === 'permissions'));
    if(doctor && doctor.fixCount > 0){
      let r;
      try{ r = await admin.runDoctor(this.model, { apply: true }); }
      catch(e){ this.routeError(e, { op: 'maintenance.doctor', inlineRendered: true }); this.setCheckup({ error: this.checkupError(e, 'The repair') }); return; }
      const text = `Fixed ${plural(r.fixCount, 'thing')} in the vault’s files.`;
      if(r.readbackError) this.savedButNotRefreshed(r.readbackError, text); else this.notify('success', text);
      await this.checkVault();
    }
    this.setCheckup({ confirm: null });
    if(perms) this.sayRepair(await this.checkInstall('permissions'), 'fixed');
  },
  /** The shell's own account of a repair: what it did, and what it could not do, by name. */
  sayRepair(r, word){
    if(!r || !r.repaired){ this.setCheckup({ error: 'The repair could not be made. Nothing was changed.' }); return; }
    const { done, failed } = r.repaired;
    if(failed.length) this.setCheckup({ error: `Not ${word}: ${failed.map((f) => `${f.path} (${f.reason})`).join('; ')}` });
    if(done.length) this.notify('success', `${plural(done.length, 'file or folder', 'files and folders')} ${word}.`);
  },
  /** The service file is broken: written again by the shell, then looked at again. */
  async reinstallService(){ await this.setLoginAgent(true); await this.checkInstall(); },
  /** "Put all back": every group the person dismissed, one call per project that has any. */
  async restoreAllDismissed(){
    const t = this.state.tidy;
    if(!t || !t.report || this._tidyActBusy) return;
    const nodes = [...new Set((t.report.findings || []).filter((f) => f.dismissed).map((f) => f.entries[0].node))];
    if(!nodes.length) return;
    this._tidyActBusy = true;
    let stale = null;
    try{
      for(const node of nodes){ const r = await write.mergeRestoreAll(this.model, node); stale = r.readbackError || stale; }
    }catch(e){
      this.routeError(e, { op: 'merge.restore_all', inlineRendered: true });
      this.setState({ tidyActErr: this.checkupError(e, 'Putting them all back') });
    }finally{
      this._tidyActBusy = false;
    }
    if(stale) this.savedButNotRefreshed(stale, 'The suggestions were put back.');
    this.setState({ tidyShowDismissed: false });
    this.runTidy();
  },

  /** The rows of parts A and B, each `{severity, text, note, acts}`.  Reads state only. */
  checkupRows(){
    const c = this.state.checkup, rows = [];
    if(!c) return rows;
    const act = (label, go) => ({ label, go, aria: label });
    for(const f of (c.install.report ? c.install.report.findings : [])){
      const acts = f.repair === 'permissions' ? [act('Fix permissions', () => this.askCheckup('permissions'))]
        : f.repair === 'leftovers' ? [act('Remove leftovers…', () => this.askCheckup('leftovers'))]
        : f.repair === 'restart_service' ? [act('Restart it', () => this.restartBroker())]
        : f.repair === 'reinstall_service' ? [act('Set it up again', () => this.reinstallService())] : [];
      const items = (f.items || []).map((i) => i.path + (i.note ? ` (${i.note})` : ''));
      rows.push({ id: f.id, severity: f.severity, text: f.text, note: items.slice(0, 4).join(', ') + (items.length > 4 ? ` and ${items.length - 4} more` : ''), acts });
    }
    const d = c.doctor.report;
    if(!d) return rows;
    for(const p of d.unfixable){
      const where = p.node ? this.labelOf(p.node) : 'The vault';
      if(p.type === 'about_unreadable') rows.push({ id: p.type, severity: 'error', text: `${where}: the descriptions, notes and favourites cannot be read.`, note: 'Its entries are not affected. Restore a backup to get them back, or set them aside and start with none.', acts: [act('Set aside…', () => this.askCheckup('aside:' + p.node)), act('Restore…', () => this.setState({ overlay: null }, () => this.openRestore()))] });
      else rows.push({ id: 'vault', severity: 'error', text: `${where}: ${p.detail}`, note: p.node ? 'A missing or altered secret comes back from a backup, or by entering it again.' : '',
        acts: [p.node ? act('Restore…', () => this.setState({ overlay: null }, () => this.openRestore())) : act('Rebuild registry…', () => this.openAdminPass('rebuild'))] });
    }
    if(d.fixCount > 0) rows.push({ id: 'fixes', severity: 'warn', text: `${plural(d.fixCount, 'file problem')} the app can fix.`, note: '', acts: [act('Fix…', () => this.askCheckup('files'))] });
    for(const w of d.warnings || []) rows.push({ id: 'warning', severity: 'warn', text: `${w.node ? this.labelOf(w.node) : 'The vault'}: ${w.detail}`, note: '', acts: [] });
    const b = backupFinding(d.backup, Math.floor(Date.now() / 1000));
    if(b) rows.push({ ...b, note: '', acts: [act('Back up now…', () => this.openAdminPass('backup'))] });
    const test = this.adm().backupTest;
    if(test && !test.restorable) rows.push({ id: 'backup_restorable', severity: 'error', text: 'The tested backup could not be opened.', note: test.problems.join('. '), acts: [act('Back up now…', () => this.openAdminPass('backup'))] });
    else if(warningsOf(test).length) rows.push({ id: 'backup_warnings', severity: 'warn', text: 'The tested backup opens, with something to know about it.', note: warningsOf(test).join('. '), acts: [] });
    return rows;
  },

  rvCheckup(c){
    const { s, tidy } = c;
    const open = s.overlay === 'tidy', k = s.checkup;
    const a = this.adm();
    const rows = open ? this.checkupRows() : [];
    const urgent = rows.filter((r) => r.severity !== 'info').map((r) => ({ ...r, mark: r.severity === 'error' ? 'var(--danger-fg)' : 'var(--warn)', word: r.severity === 'error' ? 'problem' : 'check', noteShow: !!r.note, has: r.acts.length > 0 }));
    const soft = rows.filter((r) => r.severity === 'info').map((r) => ({ ...r, mark: 'var(--mute)', word: 'tip', noteShow: !!r.note, has: r.acts.length > 0 }));
    const running = !!(k && k.running) || !!(s.tidy && s.tidy.state === 'loading');
    // what was not looked at: a part that failed or is not there, and what a part itself left out
    const not = [];
    if(k){
      const failed = (p) => { if(k[p].state === 'error' || k[p].state === 'absent') not.push(PART_NAME[p]); };
      failed('install');
      for(const x of (k.install.report ? k.install.report.skipped : [])) if(x.reason !== 'platform') not.push(`${INSTALL_NAME[x.id] || x.id} (${INSTALL_WHY[x.reason] || x.reason})`);
      failed('doctor');
      if(s.tidy && s.tidy.state === 'error') not.push(PART_NAME.scan);
      else if(tidy.partial && !(s.tidy && s.tidy.state === 'loading')) not.push('some entries (listed at the end)');
    }
    const partial = not.length > 0 || tidy.partial;
    const n = urgent.length + tidy.urgentCount;
    const done = !!(k && k.done) && !running;
    const answer = running ? (k && k.doctor.state === 'waiting' ? 'Checking this installation…' : k && k.doctor.state === 'loading' ? 'Checking the vault’s files…' : 'Checking the entries…')
      : !done ? '' : n ? `${n} ${n === 1 ? 'thing needs' : 'things need'} attention` : partial ? 'Nothing found in what was checked' : 'Everything is in order';
    const ask = k && k.confirm ? k.confirm : null;
    const perms = k && k.install.report ? k.install.report.findings.filter((f) => f.repair === 'permissions') : [];
    const fixes = k && k.doctor.report ? k.doctor.report.fixes : [];
    const left = k && k.install.report ? k.install.report.findings.filter((f) => f.repair === 'leftovers') : [];
    const paths = (fs) => fs.flatMap((f) => (f.items || []).map((i) => i.path));
    const safe = ask === 'safe' || ask === 'files' || ask === 'permissions';
    const askRows = safe ? [...(ask === 'permissions' ? [] : fixes.map((f) => fixText(f, (id) => this.labelOf(id)))), ...(ask === 'files' ? [] : paths(perms).map((p) => `${p}: readable by you only`))]
      : ask === 'leftovers' ? paths(left) : [];
    const canFix = done && ((k.doctor.report && k.doctor.report.fixCount > 0) || perms.length > 0);
    const more = soft.length + tidy.moreCount;
    const moreOpen = !!s.checkMore;
    return {
      openCheckup: () => this.openCheckup(),
      chkRun: () => this.runCheckup(true),
      chkBusy: running,
      chkRunLabel: running ? 'Checking…' : 'Check again',
      chkAnswer: answer,
      chkNotShow: done && not.length > 0,
      chkNot: 'Not checked: ' + not.join(', ') + '.',
      chkRows: urgent,
      chkFixShow: !!canFix && !ask,
      chkFix: () => this.askCheckup('safe'),
      chkAskShow: open && !!ask,
      chkAskTitle: ask === 'safe' ? 'Fix what is safe?' : safe ? 'Fix this?' : ask === 'leftovers' ? 'Remove these leftovers?' : 'Set the unreadable details aside?',
      chkAskText: safe ? 'No entry is moved, merged or removed.' : ask === 'leftovers' ? 'This cannot be undone.' : 'The file is kept beside the project under another name. The project starts with no descriptions, notes or favourites, and forgets what you dismissed.',
      chkAskRows: askRows.map((text, i) => ({ key: String(i), text })),
      chkAskGoLabel: k && k.fixing ? 'Working…' : running ? 'Checking…' : safe ? 'Fix' : ask === 'leftovers' ? 'Remove' : 'Set aside',
      chkAskBusy: !!(k && k.fixing),
      chkAskGoOff: running || !!(k && k.fixing),
      chkAskGo: () => this.confirmCheckup(),
      chkAskNo: () => this.setCheckup({ confirm: null, error: '' }),
      chkErrShow: !!(k && k.error),
      chkErr: k && k.error ? k.error : '',
      chkMoreShow: done && more > 0,
      chkMoreLabel: moreOpen ? 'Fewer suggestions' : `More suggestions (${more})`,
      chkMoreExpanded: moreOpen ? 'true' : 'false',
      chkMoreToggle: () => this.setState({ checkMore: !moreOpen }),
      chkMoreOpen: done && moreOpen,
      chkMoreRows: soft,
      chkTestOpen: () => this.openAdminPass('test'),
      chkTestShow: !!a.backupTest,
      chkTestText: a.backupTest ? backupTestText(a.backupTest, (t) => new Date(t * 1000).toLocaleDateString()) : '',
      chkTestColor: !a.backupTest ? 'var(--ash)' : !a.backupTest.restorable ? 'var(--danger-fg)' : warningsOf(a.backupTest).length ? 'var(--warn)' : 'var(--ash)',
    };
  },
};
