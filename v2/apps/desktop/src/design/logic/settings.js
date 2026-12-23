/* Settings, grants, operations, audit, about and help.  (The cosmetic choices and the supporter extras moved to extras.js with the 2026-10-18 design drop.)
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.  Settings/admin lane (WP-D).
   Split from the upstream monolith (design-upstream/PROVENANCE.md, ADR-075).

   Everything here reaches the broker through `admin.*` (src/vault/actions/admin.ts), `session.*` (the second-factor enrolment of
   Settings → Security) and the model, and every rejection goes through routeError.  What this file keeps of its own:
     - preferences: applied from `credmgr_prefs` when the app mounts, written back by afterUpdate() when a setting changes
     - the working state of the administration screens, under ONE state key, `admin` (results, the audit rows, the open
       prompt).  It is dropped whenever the vault locks.  A passphrase is NOT in it: the prompt's inputs are uncontrolled and
       their text is read at the moment of the call (this._adminPass), so a passphrase never sits in React state. */

import { FONT_LICENCES } from "./font-licences.js";
import { cleanFactor, factorReady } from "./gates.js";
import { focusUnlessReached } from "./focus.js";
import { SECTIONS, sectionOf } from "./sections.js";
import { admin, AUTO_LOCK_CHOICES, classifyError, errorCode, PREF_KEYS, RETAIN_CHOICES, CLIPBOARD_CHOICES, REVEAL_CHOICES, savePrefs, session as sessionActions, storedPrefs, write } from "../../vault/index";

/** The five donation addresses.  They are copied from v2/DONATE.md; tests/unit/wp-d.test.ts holds the two in step. */
export const DONATE_CHAINS = [
  {chain:'Ethereum & EVM chains',short:'EVM',address:'0x63AD9e7a8f0451bc2b8D03B3B473935F9482A3C9'},
  {chain:'Bitcoin — native segwit',short:'BTC',address:'bc1qxwkq4jgu4wen62wpqkmx3yx6x9zcv8gvl3vydt'},
  {chain:'Solana',short:'SOL',address:'i6SffLGEcaRgtSTbrktGJUjxxcWqe7hRFfRd88dCDEb'},
  {chain:'Tron — TRC-20',short:'TRX',address:'TVeDpvsf6he6vsMQosbeGT4mRZ2hHomz59'},
  {chain:'TON',short:'TON',address:'UQD7BTjZDmc3snzUlvRom6xQgGfhua_Jkhelydc8zwix4R3D'}
];

/**
 * True only in a development or test build (`vite dev`, vitest, `--mode test`): the only builds that carry the in-memory example vault, whose model
 * says `kind === 'demo'`.  A compile-time constant: in a release build it folds to `false` and every branch below that reads it, with the words
 * it shows, is dropped from the bundle (scripts/dc/verify-build.mjs fails the build if any of it is left).  Same expression as src/vault/index.ts.
 */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';

const ADMIN0 = { busy:null, last:null, verify:null, doctor:null, backup:null, audit:null, auditState:'idle', report:null, prompt:null, recovery:null, backupTest:null };

/**
 * The second-factor dialog (Settings → Security) while it is open.  `step`: loading → qr → codes, or error.  The authenticator
 * secret, the QR path and the recovery codes exist only here, only while the dialog is open (afterUpdate drops all of it the moment
 * it closes, and a lock drops it with every other dialog), and are never stored, logged or put in a notice.
 */
const GATE0 = { step:'loading', replacing:false, reason:null, qr:null, secret:'', totp:'', codes:[], codesSaved:false, busy:false };

/** What each passphrase prompt is for: the broker operation it ends in, and the words around the input. */
const PROMPTS = {
  backup:{ op:'maintenance.backup', title:'back up the vault', action:'Back up', label:'backup passphrase', repeat:true,
    body:'The backup is encrypted with this passphrase. It is not stored anywhere: keep it, because the backup cannot be opened without it.' },
  test:{ op:'maintenance.backup_check', title:'test a backup', action:'Test', label:'backup passphrase', repeat:false,
    body:'Opens the newest backup with the passphrase it was made with, and reads its list of files. Nothing is restored or changed.' },
  rotate:{ op:'maintenance.rotate_root', title:'rotate the root key', action:'Rotate', label:'vault passphrase', repeat:false,
    body:'Enter the vault passphrase again. It protects the new root key. This replaces the root key and the recovery code, and asks for Touch ID (and a fresh second factor when one is on). If Touch ID is not set up the broker refuses and nothing changes.' },
  // ADR-156: the current passphrase in the first input, the new one twice below it (`fresh`).  A root rotation under the new passphrase, so it ends in the same recovery-code dialog.
  passphrase:{ op:'vault.set_passphrase', title:'change the vault passphrase', action:'Change passphrase', label:'current passphrase', repeat:false, fresh:true,
    body:'Enter the current passphrase, then the new one twice. This also replaces the root key and the recovery code: the new code is shown once and the old one stops working. It asks for Touch ID, and a fresh second factor, when they are set up.' },
  rebuild:{ op:'maintenance.doctor', title:'rebuild the registry', action:'Rebuild', label:'passphrase of the latest backup', repeat:false,
    body:'Rebuilds the registry from the most recent backup. Enter the passphrase that backup was made with. It asks for Touch ID. If Touch ID is not set up the broker refuses and nothing changes.' }
};

/** What the grant dialog is still missing, in the order the form asks for it; '' when Create grant can be pressed.  Pure. */
export function grantMissing(g, scope){
  if(!g.reason || g.reason.trim().length < 8) return 'Create grant needs a reason of at least 8 characters.';
  if(g.from === g.to) return 'Create grant needs two different nodes.';
  if(!scope || !scope.length) return 'Create grant needs at least one of read, reveal values or notes ticked.';
  return '';
}
const pad = (n) => String(n).padStart(2, '0');
/** `MM-DD HH:MM:SS`, local time. */
const fmtTime = (ts) => { const d = new Date(ts * 1000); return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
const ORIGINS = { HumanUi: 'app', Cli: 'cli', Agent: 'agent', Native: 'native' };
const who = (actor) => { const o = String(actor || '').split(':')[0]; return ORIGINS[o] || o || '—'; };
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || one + 's')}`;
/** `YYYY-MM-DD HH:MM`, local time. */
const fmtDateTime = (ts) => { const d = new Date(ts * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`; };
/**
 * What a "recently sealed" row says about its restore window.  The broker's real end of it when its answer carried one; otherwise
 * the RULE (7 days after sealing) and nothing that looks like a clock: a fixed "ends in 7d" read the same on day 1 and on day 6.
 * The deadline, when there is one, is an absolute time, so it cannot go stale on screen.
 */
const sealWindow = (r) => (typeof r.expiresAt === 'number' && isFinite(r.expiresAt) && r.expiresAt > 0 ? `restorable until ${fmtDateTime(r.expiresAt)}` : 'restorable for 7 days after sealing');

export const settingsMethods = {
  // ─────────────── preferences ───────────────
  /** Apply the stored preferences, and install the two things that follow state afterwards (see afterUpdate).  Once. */
  initSettings(){
    if(this._settingsInit)return; this._settingsInit=true;
    const S=storedPrefs(), patch={};
    for(const k of PREF_KEYS) if(k in S) patch[k]=S[k];
    // Contrast follows the operating system until the user picks one (a stored `null` means "never picked").
    if(patch.contrastMode==null){ delete patch.contrastMode; try{ if(window.matchMedia&&window.matchMedia('(prefers-contrast: more)').matches)patch.contrastMode='high'; }catch(e){} }
    if(Object.keys(patch).length)this.setState(patch);
    // Screen-capture protection is ON in the window's own config, so the shell is told only when the user's stored choice is explicitly OFF; a missing or unreadable choice calls nothing and stays protected.
    if(S.captureProtection===false)this.applyCaptureProtection(false);
    // Whatever the vault layer's state is, the screens of this file hold nothing once it is locked.
    // (A dialog of this file that is open at that moment goes with it: a `dialog` left set with nothing to show blocks the bare shortcuts.)
    this._unsubAdmin=this.model.subscribe(()=>{ if(this.model.kind==='bridge'&&this.model.status!=='unlocked'&&(this._mlPass||this._mlCode||this._mlRetype||this.state.machineLockShown)){ this.wipeMachineLockFields(); this.setState((st)=>({machineLockShown:null,machineLockAsk:null,dialog:st.dialog==='machineLock'?null:st.dialog})); } if(this.model.kind==='bridge'&&this.model.status!=='unlocked'&&(this.state.admin||this.state.tidy||this.state.checkup||this.state.tidyUndo||this._adminPass||this._adminRepeat||this._adminNew||this._adminNewRepeat)){ this.wipeAdminPass(); this.setState((st)=>({admin:null,tidy:null,checkup:null,tidyUndo:null,overlay:st.overlay==='tidy'?null:st.overlay,dialog:(st.dialog==='adminPass'||st.dialog==='recovery')?null:st.dialog})); } });
    const base=this.componentDidUpdate;
    this.componentDidUpdate=(prevProps,prevState)=>{ base.call(this,prevProps,prevState); this.afterUpdate(prevState); };
  },
  /** After every committed update: remember a preference that changed, and let go of anything an admin dialog held once it is closed (Escape closes it without asking us). */
  afterUpdate(prev){
    if(!prev)return;
    const s=this.state, patch={};
    if(s.gateOff&&s.dialog!=='gateOff'&&!s.gateOff.busy)this.setState({gateOff:null}); // Escape closed it: the typed code goes too
    for(const k of PREF_KEYS) if(!Object.is(prev[k],s[k])) patch[k]=k==='greyscale'?!!s[k]:s[k];
    if(Object.keys(patch).length){ savePrefs(patch); this.queueSwitchboardPush(patch); } // and to the broker's registry (ADR-155), where agents read it
    if(s.overlay==='settings'&&prev.overlay!=='settings'){ this._touchAsked=false; this.loadTouch(); this._rcAsked=false; this.loadRevealConfirm(); this.loadLoginAgent(); this._mlAsked=false; this.loadMachineLock(); } // ADR-098: what Touch ID can do, asked when Settings opens
    if(s.dialog==='about'&&prev.dialog!=='about')this.loadVersion(); // asked when About opens, not at start: the app makes no call it does not need
    if(s.dialog!=='adminPass'&&(this._adminPass||this._adminRepeat||this._adminNew||this._adminNewRepeat))this.wipeAdminPass();
    if(s.dialog!=='touchRecover'&&(this._trPass||this._trCode))this.wipeTouchRecover(); // ADR-192: Escape closed it
    if(s.dialog!=='machineLock'&&(this._mlPass||this._mlCode||this._mlRetype))this.wipeMachineLockFields(); // ADR-165: the bind dialog's passphrase and codes
    // Review N1: the dialog closed (Escape, a click outside) while it showed the new code: nothing has changed, and the broker forgets it.
    if(s.dialog!=='machineLock'&&s.machineLockShown&&!s.machineLockBusy){ this.setState({machineLockShown:null,machineLockAsk:null}); admin.machineLockCancel().catch(()=>{}); }
    const gf=s.gateFlow;
    if(gf){
      // While a code is being confirmed the answer carries the recovery codes, and a window closed first would lose them: the dialog comes back.
      // Once the codes are on screen, acknowledging them is optional (Done and Esc both work; they cannot be shown again).  Closed any other way, the flow lets go of
      // its secret, its QR and its codes at once.  (Only on the unlocked app screen: a lock drops the flow, it never re-opens anything.)
      const owed=gf.step==='qr'&&gf.busy;
      if(s.dialog!=='gateEnrol'){
        if(owed&&s.screen==='app'&&this.model.status==='unlocked'){ this.setState({dialog:'gateEnrol'}); this.focusLater('[data-screen-label="Second factor"] input'); }
        else if(!owed){ this._gateSeq=(this._gateSeq||0)+1; this.setState({gateFlow:null}); }
      }
    }
    const a=s.admin;
    if(a){
      if(s.dialog!=='adminPass'&&a.prompt)this.admSet({prompt:null});
      // The new recovery code is shown ONCE and the old one is already dead, so a stray Escape (core.js closes every dialog on it)
      // must not be the end of the only copy: until it is acknowledged the dialog comes back.  Once the box is ticked, however it
      // closes, the code goes with it.  (Only on the unlocked app screen: a lock drops the code, it never re-opens anything.)
      if(a.recovery&&s.dialog!=='recovery'){
        if(a.recovery.saved)this.admSet({recovery:null});
        else if(s.screen==='app'&&this.model.status==='unlocked'){ this.setState({dialog:'recovery'}); this.focusLater('[data-screen-label="New recovery code"] input'); }
      }
    }
  },
  /**
   * Tell the shell the user's screen-capture choice.  Resolves nothing the caller needs; a failure is said in a notice.  Turning protection OFF failing is
   * harmless (the window stays hidden from capture); turning it ON failing is not, so that one is an error and the words say what is true.
   */
  /** ADR-098: read what this Mac can do for Touch ID and what is set up.  Once per opening of the Security tab. */
  loadTouch(){
    if(this._touchAsked)return; this._touchAsked=true;
    admin.touchIdState().then((t)=>{ this.setState({touch:t?{probe:t.probe,status:t.status}:null,touchLoaded:true}); })
      .catch(()=>{ this._touchAsked=false; this.setState({touchLoaded:true}); /* optional: a Mac without Touch ID just shows no row */ });
  },
  /** Turn Touch ID on or off.  A refusal (a fresh second factor, a dismissed prompt) is routed like any other; the state is re-read after. */
  async setTouch(on){
    if(this._touchBusy)return;
    const t=this.state.touch;
    // Keys are enrolled and this Mac holds none: every step would ask for a key nobody here has (ADR-192).
    if(t&&t.status&&t.status.enrolled.length&&!t.probe.keyOnThisMac){ this.openTouchRecover(); return; }
    this._touchBusy=true; this.setState({touchBusy:true});
    try{
      if(on) await admin.touchIdSetUp(); else await admin.touchIdTurnOff();
      this.notify('success',on?'Touch ID is on. You can unlock with it from the Lock screen.':'Touch ID is off.');
    }catch(e){ this.routeError(e,{op:on?'device.enrol':'device.remove'}); }
    finally{
      this._touchBusy=false; this._touchAsked=false;
      this.setState({touchBusy:false}); this.loadTouch();
    }
  },
  /** ADR-192: the last door for a lost key.  Like the machine-lock dialog, the typed values live on `this`, never in state, and go with the dialog. */
  openTouchRecover(){
    this.wipeTouchRecover();
    this.setState((st)=>({dialog:'touchRecover',fieldErrors:{...(st.fieldErrors||{}),touchRecover:''}}));
    this.focusLater('input[data-touch-recover-pass]');
  },
  wipeTouchRecover(){ this._trPass=''; this._trCode=''; try{ document.querySelectorAll('input[data-touch-recover]').forEach((el)=>{ el.value=''; }); }catch(e){} },
  closeTouchRecover(){ if(this.state.touchRecoverBusy)return; this.wipeTouchRecover(); this.setState({dialog:null}); },
  async submitTouchRecover(){
    if(this.state.touchRecoverBusy)return;
    const pass=this._trPass||'', code=(this._trCode||'').trim();
    const say=(m)=>this.setState((st)=>({fieldErrors:{...(st.fieldErrors||{}),touchRecover:m}}));
    if(!pass||!code){ say('Enter the vault passphrase and your recovery code.'); return; }
    this.wipeTouchRecover(); say('');
    this.setState({touchRecoverBusy:true});
    try{
      await admin.touchIdRecover(pass,code);
      this.setState({dialog:null});
      this.notify('success','The old Touch ID key is removed. You can set up Touch ID on this Mac now.');
    }catch(e){
      if(errorCode(e)==='malformed_request'){ this.setState({dialog:null}); this.notify('info','No Touch ID key is set up for this vault any more. Nothing was changed.'); }
      else this.routeError(e,{op:'presence.recover',field:'touchRecover',inlineRendered:true});
    }finally{
      this.setState({touchRecoverBusy:false}); this._touchAsked=false;
      if(this.model.status==='unlocked')this.loadTouch();
    }
  },
  // ─────────────── start at login (ADR-156) ───────────────
  /**
   * ADR-192: an update replaces the app and leaves the broker of the old one running.  Asked once per page, at boot: when the login agent is
   * this app's and the broker that answered is another version, it is loaded again.  Only while the vault is locked (a restart locks it);
   * otherwise Settings offers it, and the next lock reloads the page, which asks again.
   */
  async refreshOldBroker(){
    if(DEMO_BUILD&&this.model.kind!=='bridge')return;
    const v=__CREDMGR_VERSION__;
    if(this._brokerAsked||this.model.brokerVersion===undefined||this.model.brokerVersion===v)return; // never answered, or the same build
    this._brokerAsked=true;
    let la=null;
    try{ la=await admin.loginAgentState(); }catch(e){ return; }
    if(!la||!la.loaded||!la.current)return;
    this.setState({brokerStale:true});
    if(this.model.status!=='locked'||this.model.openElsewhere||!this.lockScreenIdle())return;
    await this.restartBroker();
  },
  /** Nothing typed and nothing under way on the Lock screen. */
  lockScreenIdle(){
    const s=this.state;
    return s.screen==='lock'&&!s.lockBusy&&!s.lockWait&&!this._unlocking&&![s.passInput,s.twofa,s.recoverPass,s.recoverCode,s.forgotCode,s.forgotPass,s.forgotRepeat,s.forgotFactor].some(Boolean);
  },
  /**
   * Load the login agent again, and believe the broker that answers afterwards rather than launchd.  Unlocking waits meanwhile (a login would
   * reach a broker on its way out), and what is typed on the Lock screen stays.
   */
  async restartBroker(){
    if(this.state.loginAgentBusy||this._unlocking)return;
    this._unlocking=true; this.setState({loginAgentBusy:true,brokerRestarting:true});
    let la=null, version;
    try{
      try{ la=await admin.loginAgentRestart(); }catch(e){ /* the answer below says which broker runs, if any */ }
      for(let n=0;n<(la&&la.loaded?12:1);n++){
        if(n)await new Promise((r)=>setTimeout(r,500));
        version=await this.model.askBrokerVersion();
        if(version===__CREDMGR_VERSION__)break;
      }
    }finally{ this._unlocking=false; this.setState({loginAgentBusy:false,brokerRestarting:false}); }
    const done=version===__CREDMGR_VERSION__;
    this.setState({brokerStale:!done&&version!==undefined,...(la?{loginAgent:la}:{})});
    if(done)this.notify('success','CredMgr was updated, so its background service was restarted.');
    else if(version!==undefined)this.notify('warn','The background service is still the one from before the update. Open Settings, Security, Start the broker at login, and choose Update; or log out of the Mac and in again.');
    else this.notify('warn','The background service did not start again after the update. Allow CredMgr in System Settings, General, Login Items if macOS asks, then choose Retry; or log out of the Mac and in again.');
    this.loadLoginAgent();
    if(this.state.screen==='lock'&&version!==undefined)await this.model.boot().catch(()=>{}); // what the new broker offers; the screen and its fields stay
    else await this.retryBoot();
  },
  /** What the launch agent looks like.  Local to the shell (no broker call), so it is asked on the broker-down screen too.  `null` = not offered (no shell, not a Mac). */
  loadLoginAgent(){
    if(this._laAsked)return; this._laAsked=true;
    admin.loginAgentState().then((st)=>{ this._laAsked=false; this.setState({loginAgent:st}); })
      .catch(()=>{ this._laAsked=false; this.setState({loginAgent:null}); }); // optional, like the Touch ID row: a shell that cannot say offers nothing
  },
  /** Turn it on (the click is the ask: the row says what it writes) or off (asked once more first: it stops the broker the agent started). */
  async setLoginAgent(on,from){
    if(this.state.loginAgentBusy)return;
    if(!on&&!this.state.loginAgentOffAsk){ this.setState({loginAgentOffAsk:true}); return; }
    this.setState({loginAgentBusy:true,loginAgentOffAsk:false});
    try{
      const st=on?await admin.loginAgentTurnOn():await admin.loginAgentTurnOff();
      this.setState({loginAgent:st});
      if(from==='brokerdown'){ this.notify('success','The broker is starting. Retrying…'); clearTimeout(this._laRetryT); this._laRetryT=setTimeout(()=>this.retryBoot(),1500); }
      else this.notify('success',on?'The broker now starts when you log in.':'The broker no longer starts at login. Start credmgrd yourself next time.');
    }catch(e){
      const code=errorCode(e);
      this.notify('error',code==='login_agent_failed'
        ?(on?'Could not set the broker to start at login. Nothing else was changed. Check that credmgrd is installed (RELEASE.md section 3).':'Could not stop the broker from starting at login. The agent file may still be there.')
        :'Could not change start at login ('+(code||'unknown')+').');
    }finally{ this.setState({loginAgentBusy:false}); this.loadLoginAgent(); }
  },

  // ─────────────── the machine lock (ADR-165) ───────────────
  /** Whether the passphrase file is sealed to this Mac.  Once per opening of the Security tab; `null` (no row) when it cannot be asked. */
  loadMachineLock(){
    if(this._mlAsked)return; this._mlAsked=true;
    admin.machineLockState().then((st)=>{ this.setState({machineLock:st}); })
      .catch(()=>{ this._mlAsked=false; this.setState({machineLock:null}); });
  },
  /**
   * Both directions are asked first, in a dialog that says what happens if this Mac is replaced (the recovery code is the way back).
   * Review P1-1: turning it on asks for the vault passphrase and the CURRENT recovery code, which the broker proves before anything
   * changes; turning it off asks for the passphrase (sent only when typed: the broker needs it where no Touch ID key and no second
   * factor are set up).  Review N1: turning it on is two steps in the same dialog.  The first (`bind`) sends both values and nothing
   * changes; the broker answers the NEW recovery code.  The second (`confirm`) shows that code and asks for it typed back, and only the
   * typed-back code turns the lock on, so the person provably holds the code that becomes the only one that works.  Closing the dialog
   * between the steps changes nothing (the broker is told to forget it).  Like the passphrase prompt, the typed values live on `this`,
   * never in React state, and are wiped on close; the shown code lives in state only while the dialog shows it.
   */
  askMachineLock(on){
    if(this.state.machineLockBusy)return;
    this.wipeMachineLockFields();
    this.setState({dialog:'machineLock',machineLockAsk:on?'bind':'unbind',machineLockError:'',machineLockShown:null,machineLockFactorAgain:false});
    this.focusLater(on?'input[data-machine-lock-pass]':'[data-machine-lock-cancel]');
  },
  wipeMachineLockFields(){ this._mlPass=''; this._mlCode=''; this._mlRetype=''; this._mlFactor=''; try{ document.querySelectorAll('input[data-machine-lock-secret]').forEach((el)=>{ el.value=''; }); }catch(e){} },
  cancelMachineLock(){
    const waiting=!!this.state.machineLockShown;
    this.wipeMachineLockFields();
    this.setState({dialog:null,machineLockAsk:null,machineLockError:'',machineLockShown:null});
    if(waiting)admin.machineLockCancel().catch(()=>{});
  },
  async setMachineLock(on){
    if(this.state.machineLockBusy)return;
    if(on&&this.state.machineLockAsk==='confirm')return this.confirmMachineLockCode();
    const pass=this._mlPass||'', code=(this._mlCode||'').trim();
    if(on&&!pass){ this.setState({machineLockError:'Enter the vault passphrase.'}); return; }
    if(on&&!code){ this.setState({machineLockError:'Enter your current recovery code.'}); return; }
    // ADR-174 O-5: with a second factor and no Touch ID, turning the lock on needs a fresh authenticator code (Touch ID, where it is set
    // up, is asked by the shell itself for each step).
    const needFactor=on&&!!(this.state.machineLock&&this.state.machineLock.bindProof==='secondFactor');
    const factor=(this._mlFactor||'').trim();
    if(needFactor&&!factor){ this.setState({machineLockError:'Enter the 6-digit code from your authenticator.'}); return; }
    if(needFactor&&!(await this.giveMachineLockFactor(factor)))return;
    this.wipeMachineLockFields();
    if(on){
      // Step one: nothing changes; the broker answers the new code (or, already bound, re-keys on the commit with no code).
      this.setState({machineLockBusy:true,machineLockError:''});
      let prepared=null;
      try{ prepared=await admin.machineLockPrepare(pass,code); }
      catch(e){
        if(e&&e.code==='two_factor_required'){ this.setState({machineLockBusy:false,machineLockError:'A fresh code from your authenticator is needed. Nothing has changed. Type the passphrase, the recovery code and a new authenticator code, then press Next.'}); return; }
        this.setState({machineLockBusy:false,dialog:null,machineLockAsk:null}); this.routeError(e,{op:'keystore.bind'}); return;
      }
      if(prepared.already||!prepared.newRecoveryCode){ this.setState({machineLockBusy:false}); return this.finishMachineLockOn(undefined); }
      this.setState({machineLockBusy:false,dialog:'machineLock',machineLockAsk:'confirm',machineLockShown:String(prepared.newRecoveryCode),machineLockError:''});
      this.focusLater('input[data-machine-lock-retype]');
      return;
    }
    this.setState({machineLockBusy:true,dialog:null,machineLockAsk:null,machineLockError:''});
    try{
      const st=await admin.machineLockTurnOff(pass||undefined);
      this.setState({machineLock:st});
      this.notify('success','The machine lock is off. The passphrase opens a copy of the vault folder on any computer again.');
    }catch(e){ this.routeError(e,{op:'keystore.unbind'}); }
    finally{
      this.setState({machineLockBusy:false}); this._mlAsked=false;
      if(this.model.status==='unlocked')this.loadMachineLock();
    }
  },
  /** Step two: the new code typed back.  A code that is not the one shown keeps the dialog open (nothing changed). */
  async confirmMachineLockCode(){
    if(this.state.machineLockBusy)return;
    const typed=(this._mlRetype||'').trim();
    if(!typed){ this.setState({machineLockError:'Type the new recovery code back, exactly as shown above.'}); return; }
    if(this.state.machineLockFactorAgain){
      const factor=(this._mlFactor||'').trim();
      if(!factor){ this.setState({machineLockError:'Enter a fresh 6-digit code from your authenticator.'}); return; }
      if(!(await this.giveMachineLockFactor(factor)))return;
    }
    return this.finishMachineLockOn(typed);
  },
  /** ADR-174 O-5: give the second factor (the step-up's five-minute window).  A refused code keeps the dialog and says why; it is single-use, so it is cleared. */
  async giveMachineLockFactor(factor){
    this.setState({machineLockBusy:true,machineLockError:''});
    try{ await sessionActions.stepUp(this.model,factor); return true; }
    catch(e){
      this._mlFactor=''; try{ document.querySelectorAll('input[data-machine-lock-factor]').forEach((el)=>{ el.value=''; }); }catch(_){}
      const r=classifyError(e,{op:'vault.gate_verify',field:'code'});
      if(r.route==='inline'){ this.setState({machineLockError:r.message}); return false; }
      this.wipeMachineLockFields();
      this.setState({dialog:null,machineLockAsk:null,machineLockShown:null});
      this.routeError(e,{op:'vault.gate_verify'});
      return false;
    }
    finally{ this.setState({machineLockBusy:false}); }
  },
  async finishMachineLockOn(typed){
    this.setState({machineLockBusy:true,machineLockError:''});
    let pendingAfter=false;
    try{
      const st=await admin.machineLockConfirm(typed);
      this.wipeMachineLockFields();
      pendingAfter=!!st.completionPending;
      this.setState({machineLock:st,dialog:null,machineLockAsk:null,machineLockShown:null});
      if(Array.isArray(st.rekeyFailed)&&st.rekeyFailed.length)this.notify('warn','Locked to this Mac, but '+st.rekeyFailed.length+' project(s) kept their old key: '+st.rekeyFailed.map((f)=>String(f.node)).join(', ').slice(0,200)+'. Turn the lock on again to finish.');
      else if(pendingAfter)this.notify('warn','The vault is locked to this Mac and the recovery code you typed back is the live one. Moving the last files into place did not finish, so the vault locked itself: unlock it, then turn the lock on again to finish.');
      else this.notify('success',st.changed
        ?'The vault is locked to this Mac. The recovery code you typed back is now the only one that works: copies of the vault folder made from now on open elsewhere only with it.'
        :'The vault was already locked to this Mac.');
    }catch(e){
      if(e&&e.code==='recovery_code_mismatch'){
        // The prepared bind still waits: let them check what they wrote down.
        this._mlRetype=''; try{ document.querySelectorAll('input[data-machine-lock-retype]').forEach((el)=>{ el.value=''; }); }catch(_){}
        this.setState({machineLockError:'That is not the code shown above. Nothing has changed. Check what you wrote down and type it again.'});
      } else if(e&&e.code==='two_factor_required'){
        // ADR-174 O-5: the step-up's five minutes ran out while the code was written down; the prepared bind still waits.
        this._mlFactor='';
        this.setState({machineLockFactorAgain:true,machineLockError:'Five minutes have passed since your authenticator code. Nothing has changed. Enter a fresh code below and press "Turn the lock on" again.'});
        this.focusLater('input[data-machine-lock-factor]');
      } else {
        this.wipeMachineLockFields();
        this.setState({dialog:null,machineLockAsk:null,machineLockShown:null});
        this.routeError(e,{op:'keystore.bind_commit'});
      }
    }
    finally{
      this.setState({machineLockBusy:false}); this._mlAsked=false;
      // A bind whose rotation's last step is pending has locked the vault: nothing reads after it.
      if(!pendingAfter&&this.model.status==='unlocked')this.loadMachineLock();
    }
  },

  // ─────────────── the cross-node anomaly alarm (ADR-156) ───────────────
  /** Acknowledge the alarm (the notice bar's dismiss, and its link to the audit view: having looked is having seen).  The broker resets its count; the model drops the bar. */
  async ackAnomalies(openAudit){
    if(openAudit)this.setState({overlay:'settings',setSection:'activity',setMore:null},()=>this.loadAudit());
    if(this._anomalyAcking)return; this._anomalyAcking=true;
    try{ await admin.acknowledgeAnomalies(this.model); }
    catch(e){ this.routeError(e,{op:'vault.anomalies_ack'}); }
    finally{ this._anomalyAcking=false; }
  },

  async applyCaptureProtection(enabled){
    try{
      const r=await admin.setCaptureProtection(enabled);
      if(r&&!r.applied)throw new Error('not applied');
      this.setState({captureFailed:false});
    }catch(e){
      // The switch shows what the window does, not what was asked.  Off refused: it is still hidden, so the choice goes back to on.  On
      // refused: the choice stays (it is applied again at the next start) and the row says it is not hidden now.
      if(enabled)this.setState({captureFailed:true}); else this.setState({captureProtection:true,captureFailed:false});
      this.notify(enabled?'error':'warn',enabled?'Could not hide the window from screen capture. It may still appear in screenshots and screen shares.':'Could not change screen-capture protection. The window stays hidden from capture.');
    }
  },
  loadVersion(){
    if(this._versionAsked)return; this._versionAsked=true;
    const failed=()=>{ this._versionAsked=false; this.setState({versionFailed:true}); }; // asked again the next time About opens
    admin.appVersion().then((v)=>{ if(v)this.setState({appVersion:v,versionFailed:false}); else failed(); }).catch(failed);
  },

  // ─────────────── the administration working state ───────────────
  adm(){ return {...ADMIN0,...(this.state.admin||{})}; },
  /** Merge into the admin working state; `extra` carries other state keys that must change in the SAME commit (a dialog opening with its data). */
  admSet(patch,extra){ this.setState((st)=>({...(extra||{}),admin:{...ADMIN0,...(st.admin||{}),...patch}})); },
  /**
   * Run one broker operation for a screen of this file: one at a time, a plain notice in the browser preview (which has no
   * broker), and every rejection through routeError.  Resolves {ok:true,value} or {ok:false,route} - never rejects.
   * `ctx.reload` re-reads what the calling screen shows; it runs, and is waited for, BEFORE the router reloads the graph on a
   * "changed underneath you" answer: two reads in flight publish over each other and the later one wins with older data.
   */
  async runAdmin(op,fn,ctx){
    const {reload,...rest}=ctx||{};
    if(DEMO_BUILD&&this.model.kind==='demo'){ this.notify('info','This browser preview has no broker. Open the CredMgr app to use this.'); return {ok:false,route:null}; }
    if(this.adm().busy)return {ok:false,route:null};
    this.admSet({busy:op});
    try{ return {ok:true,value:await fn()}; }
    catch(e){
      if(reload&&classifyError(e,rest).route==='refresh'){ try{ await reload(); }catch(x){ this.routeError(x,{op}); } }
      return {ok:false,route:this.routeError(e,{op,...rest})};
    }
    finally{
      if(this.state.admin)this.admSet({busy:null}); // a lock during the call already dropped the working state: do not bring it back
      const owed=this._sectionOwed; this._sectionOwed=null; // a section opened while this ran could not read what it shows: now it can
      if(owed)queueMicrotask(()=>{ if(this.state.overlay==='settings'&&sectionOf(this.state).section===owed){ if(owed==='backup')this.verifyOnce(); else this.loadAudit(); } });
    }
  },
  /** Forget what the passphrase prompt's inputs hold (the text lives in the inputs, not in state). */
  wipeAdminPass(){ this._adminPass=''; this._adminRepeat=''; this._adminNew=''; this._adminNewRepeat=''; try{ document.querySelectorAll('input[data-admin-pass]').forEach((el)=>{ el.value=''; }); }catch(e){} },
  /** Move the keyboard into a dialog that opened over an overlay (core.js only focuses a dialog when nothing was open before it). */
  /** The scheduled focus move.  `data-focus-settled` marks the element the move has landed on, so a test (and anything assistive) can wait for the move instead of racing it. */
  focusLater(selector){ setTimeout(()=>{ try{ focusUnlessReached(document.querySelector(selector)); }catch(e){} },40); }, // T26: not over a text control the user already reached
  labelOf(id){ const n=this.node(id); return n?n.label:String(id); },
  entryNameOf(node,id){ const e=(this.vault.entries[node]||[]).find((x)=>x.id===id); return e?e.name:String(id); },

  // ─────────────── sections ───────────────
  /** Go to a section of Settings and read what it shows. */
  openSection(id){
    this.setState({setSection:id,setMore:null});
    if(id==='activity')this.loadAudit();
    if(id==='agents')this.loadAgents();
    if(id==='backup')this.verifyOnce();
    if(id==='security'){ this._touchAsked=false; this.loadTouch(); this._rcAsked=false; this.loadRevealConfirm(); this.loadLoginAgent(); this._mlAsked=false; this.loadMachineLock(); }
  },
  /** The integrity check runs by itself the first time Backup is opened after an unlock (ADR-191); Check-up looks at everything. */
  verifyOnce(){ if(DEMO_BUILD&&this.model.kind!=='bridge')return; if(this.model.status!=='unlocked'||this.adm().verify)return; if(this.adm().busy){ this._sectionOwed='backup'; return; } return this.doVerify(); },

  // ─────────────── turning two-factor login off (ADR-191) ───────────────
  setGateOff(patch){ this.setState((st)=>st.gateOff?{gateOff:{...st.gateOff,...patch}}:{}); },
  openGateOff(){
    if(this.model.status!=='unlocked'){ this.notify('info','Unlock the vault first. Nothing was changed.'); return; }
    this.setState({dialog:'gateOff',gateOff:{code:'',error:'',busy:false}});
    this.focusLater('[data-gate-off-code]');
  },
  closeGateOff(){ if(this.state.gateOff&&this.state.gateOff.busy)return; this.setState({dialog:null,gateOff:null}); },
  /** The code first (it opens the broker's five-minute step-up), then the removal, which asks for Touch ID where it is set up. */
  async confirmGateOff(){
    const g=this.state.gateOff;
    if(!g||g.busy||!factorReady(g.code))return;
    this.setGateOff({busy:true,error:''});
    try{ await sessionActions.turnOffGate(this.model,g.code); }
    catch(e){
      const code=errorCode(e);
      this.setGateOff({busy:false,code:'',error:code==='gate_verification_failed'?'That code was not accepted. Try the next one.':code==='rate_limited'?'Too many attempts. Wait a moment, then try again.':'Two-factor login is still on.'});
      if(code!=='gate_verification_failed'&&code!=='rate_limited')this.routeError(e,{op:'vault.gate_remove'});
      this.focusLater('[data-gate-off-code]');
      return;
    }
    this.setState((st)=>({gateOff:null,dialog:st.dialog==='gateOff'?null:st.dialog}));
    if(this.state.tfUntil){ clearInterval(this._tfI); this.setState({tfUntil:0}); } // the broker closed the step-up window with the factor
    const text='Two-factor login is off. Your passphrase, or Touch ID, now opens the vault by itself.';
    try{ await this.model.refresh({graph:true}); }catch(e){ this.savedButNotRefreshed(e,text); return; } // the projects that asked for it no longer do
    this.notify('success',text);
  },

  // ─────────────── the second factor (Settings → Security) ───────────────
  /** Merge into the open dialog's flow.  Nothing happens once the dialog has been closed: a late answer must not bring a secret back. */
  setGate(patch){ this.setState((st)=>st.gateFlow?{gateFlow:{...st.gateFlow,...patch}}:{}); },
  /** Open the dialog and stage an enrolment.  Over a second factor already in force the broker wants a FRESH code first (two_factor_required): the dialog says how. */
  openGateEnrol(){
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info','Setting up a second factor needs the CredMgr app: this page has no broker. Nothing was changed.'); return; }
    if(this.model.status!=='unlocked'){ this.notify('info','Unlock the vault first. Nothing was changed.'); return; }
    this.setState((st)=>({dialog:'gateEnrol',gateFlow:{...GATE0,replacing:!!this.model.gateConfirmed},fieldErrors:{...(st.fieldErrors||{}),gateEnrol:''}}));
    this.focusLater('[data-screen-label="Second factor"] button'); // opened over Settings, so the design schedules no focus move of its own
    return this.startGateEnrol();
  },
  /** The same dialog for a project's own second factor (ADR-135); opened from Project options. */
  openNodeGate(node){
    this.setState((st)=>({dialog:'gateEnrol',nodeOpts:null,noMore:null,gateFlow:{...GATE0,node},fieldErrors:{...(st.fieldErrors||{}),gateEnrol:''}}));
    this.focusLater('[data-screen-label="Second factor"] button');
    return this.startGateEnrol();
  },
  async startGateEnrol(){
    const own=(this.state.gateFlow||{}).node||null;
    const seq=(this._gateSeq=(this._gateSeq||0)+1);
    this.setState((st)=>({fieldErrors:{...(st.fieldErrors||{}),gateEnrol:''}}));
    this.setGate({step:'loading',reason:null,totp:'',busy:false});
    try{
      const g=sessionActions.describeEnrolment(await (own?write.beginNodeGate(own):sessionActions.beginGateEnrolment(this.model)));
      if(seq===this._gateSeq){ this.setGate({step:'qr',qr:g.qr,secret:g.secret,totp:''}); this.focusLater('[data-screen-label="Second factor"] input[aria-label="authenticator code"]'); } // an answer for a dialog that was closed (or reopened) meanwhile is dropped
    }catch(e){
      if(seq!==this._gateSeq)return;
      if(errorCode(e)==='two_factor_required'){ this.setGate({step:'factor',reason:null,totp:''}); this.focusLater('[data-gate-factor]'); return; }
      this.setGate({step:'error',reason:errorCode(e)});
      this.routeError(e,{op:own?'node.gate_enroll_begin':'vault.gate_enroll_begin',field:'gateEnrol',inlineRendered:true});
    }
  },
  /** Replacing the factor in force: its own code (or a backup code) first, then the new enrolment starts. */
  async giveGateFactor(){
    const g=this.state.gateFlow;
    if(!g||g.busy||g.step!=='factor'||!factorReady(g.totp))return;
    const seq=this._gateSeq;
    this.setState((st)=>({fieldErrors:{...(st.fieldErrors||{}),gateEnrol:''}}));
    this.setGate({busy:true});
    try{ await sessionActions.stepUp(this.model,g.totp,g.node||''); }
    catch(e){
      if(seq!==this._gateSeq)return;
      this.setGate({busy:false,totp:''});
      this.routeError(e,{op:'vault.gate_verify',field:'gateEnrol',inlineRendered:true});
      this.focusLater('[data-gate-factor]');
      return;
    }
    if(seq===this._gateSeq)return this.startGateEnrol();
  },
  async confirmGateEnrol(){
    const g=this.state.gateFlow;
    if(!g||g.busy||g.step!=='qr'||!/^\d{6}$/.test(g.totp||''))return;
    const seq=this._gateSeq;
    this.setState((st)=>({fieldErrors:{...(st.fieldErrors||{}),gateEnrol:''}}));
    this.setGate({busy:true});
    try{
      const done=g.node?await write.confirmNodeGate(this.model,g.node,g.totp):await sessionActions.confirmGateEnrolment(this.model,g.totp);
      const codes=done.recoveryCodes;
      if(done.readbackError)this.savedButNotRefreshed(done.readbackError,'The second factor was set up.');
      if(seq!==this._gateSeq||!this.state.gateFlow){
        // The broker accepted the code, and the window it would have shown the recovery codes in is gone (a lock came first).  The codes are dropped
        // unseen, never parked anywhere; say so, and how to get new ones.
        this.notify('warn','The second factor was set up, but this window closed before its recovery codes could be shown. Replace it from '+(g.node?'Project options':'Settings → Security')+' to get new ones.');
        return;
      }
      this.setGate({busy:false,step:'codes',codes,codesSaved:false,qr:null,secret:'',totp:''});
      this.focusLater('[data-screen-label="Second factor"] input[type="checkbox"]');
    }catch(e){
      if(seq!==this._gateSeq)return;
      this.setGate({busy:false,totp:''});
      this.routeError(e,{op:g.node?'node.gate_enroll_confirm':'vault.gate_enroll_confirm',field:'gateEnrol',inlineRendered:true});
      if(errorCode(e)==='gate_not_enrolling')this.setGate({step:'error',reason:'gate_not_enrolling'});
    }
  },
  /** Close without finishing (Cancel, or the scrim).  Not while a confirmation is in flight. */
  closeGateEnrol(){
    const g=this.state.gateFlow;
    if(g&&g.busy)return; // not while a confirmation is in flight
    this.setState({dialog:null});
  },
  finishGateEnrol(){
    const g=this.state.gateFlow;
    if(!g||g.step!=='codes')return;
    this.setState({dialog:null});
    this.notify('success',g.node?`“${this.labelOf(g.node)}” now has a second factor of its own. Its code is asked of you too, and opens the project for five minutes.`:g.replacing?'Second factor replaced.':'Second factor set up. The vault now asks for a code at every unlock.');
  },

  // ─────────────── grants ───────────────
  async doCreateGrant(){
    const g=this.state.grant;
    const scope=['read','reveal','notes'].filter((k)=>g.caps[k]);
    const r=await this.runAdmin('grant.create',()=>admin.createGrant(this.model,g.from,{kind:'node',nodeId:g.to},scope,g.reason.trim()));
    if(!r.ok)return; // a refusal (presence) is already on screen; the dialog stays so nothing the user typed is lost
    this.setState((st)=>({dialog:null,grant:{...st.grant,reason:''}}));
    if(r.value.readbackError)this.savedButNotRefreshed(r.value.readbackError,'Grant created.'); // created; the list on screen is out of date
    else this.notify('success','Grant created.');
  },
  async doRevokeGrant(id){
    const r=await this.runAdmin('grant.revoke',()=>admin.revokeGrant(this.model,id),{reload:()=>this.model.refresh({grants:true})}); // already revoked elsewhere: the list says what the broker says
    if(!r.ok)return;
    if(r.value.readbackError)this.savedButNotRefreshed(r.value.readbackError,'Grant revoked.'); // revoked; the list on screen is out of date
    else this.notify('success','Grant revoked.');
  },

  // ─────────────── audit ───────────────
  async loadAudit(){
    if(DEMO_BUILD&&this.model.kind==='demo'){ this.admSet({auditState:'preview',audit:null}); return; }
    const before=this.adm();
    if(before.busy){ this._sectionOwed='activity'; return; }
    this.admSet({auditState:'loading'});
    const r=await this.runAdmin('audit.tail',()=>admin.readAudit(this.model,50));
    if(r.ok)this.admSet({auditState:'ready',audit:r.value});
    // A failed read says so and shows NO rows: the last good read is older than the failure, and rows left under "could not be read" would pass for the trail.
    else if(r.route)this.admSet({auditState:'error',audit:null});
    // No route = another operation was running and this one never started: the screen stays as it was.
    else this.admSet({auditState:before.auditState,audit:before.audit});
  },
  /** The full record needs presence: today this is the refusal, shown honestly.  If a broker ever answers, the record is summarised. */
  async openAuditRecord(id){
    const r=await this.runAdmin('audit.get',()=>admin.getAudit(this.model,id));
    if(r.ok){ const a=r.value; this.notify('info',`${a.action} · ${a.node?this.labelOf(a.node):'vault'} · ${a.decision||'recorded'}`); }
  },
  async doAuditReport(){
    const r=await this.runAdmin('audit.tail',()=>admin.readAudit(this.model,500));
    if(!r.ok)return;
    const since=Math.floor(Date.now()/1000)-30*86400;
    const rows=r.value.filter((a)=>a.timestamp>=since&&(a.decision==='deny'||/^grant/i.test(a.action)));
    this.admSet({report:{rows,read:r.value.length},last:'report'});
  },

  // ─────────────── maintenance ───────────────
  async doVerify(){
    const r=await this.runAdmin('maintenance.verify',()=>admin.verifyVault(this.model));
    if(r.ok)this.admSet({verify:{...r.value,at:Date.now()},last:'verify'});
  },
  /**
   * `apply: false` is the dry run (what would be fixed); apply only after the user has read it.  A plain run never touches the seals older than
   * seven days: `purge` (the separate "Doctor with purge" row, ADR-089 and B-7) adds `purgeExpiredSeals`; its dry run lists them, Apply removes the
   * retained originals for good, and Apply keeps the flag of the run that was read.
   */
  async doDoctor(apply,purge){
    const r=await this.runAdmin('maintenance.doctor',()=>admin.runDoctor(this.model,{apply:!!apply,...(purge?{purgeExpiredSeals:true}:{})}));
    if(!r.ok)return;
    const {readbackError,...doctor}=r.value;
    this.admSet({doctor:{...doctor,purge:!!purge},last:'doctor'});
    if(doctor.applied){
      const text=(doctor.fixCount?`Applied ${plural(doctor.fixCount,'fix','fixes')}.`:'Nothing could be fixed.')+(doctor.unfixable.length?` ${plural(doctor.unfixable.length,'problem')} left.`:'');
      if(readbackError)this.savedButNotRefreshed(readbackError,text); // applied; the graph on screen has not caught up
      else this.notify(doctor.unfixable.length?'warn':'success',doctor.fixCount||doctor.unfixable.length?text:'Nothing needed fixing.');
    }
  },
  openAdminPass(kind){
    if(DEMO_BUILD&&this.model.kind==='demo'){ this.notify('info','This browser preview has no broker. Open the CredMgr app to use this.'); return; }
    this.wipeAdminPass();
    this.setState((st)=>({dialog:'adminPass',fieldErrors:{...(st.fieldErrors||{}),adminPass:''},admin:{...ADMIN0,...(st.admin||{}),prompt:{kind}}}));
    this.focusLater('input[data-admin-pass]');
  },
  closeAdminPass(){ this.wipeAdminPass(); this.admSet({prompt:null},{dialog:null}); },
  setAdminPassError(message){ this.setState((st)=>({fieldErrors:{...(st.fieldErrors||{}),adminPass:message}})); },
  /** The passphrase prompt's Submit: read the inputs once, hand the text to the broker, keep none of it. */
  async submitAdminPass(){
    const p=this.adm().prompt, def=p&&PROMPTS[p.kind];
    if(!def||this.adm().busy)return;
    const pass=this._adminPass||'', again=this._adminRepeat||'', fresh=this._adminNew||'', fresh2=this._adminNewRepeat||'';
    if(!pass){ this.setAdminPassError(def.fresh?'Enter the current passphrase.':'Enter the passphrase.'); return; }
    if(def.repeat&&pass!==again){ this.setAdminPassError('The two passphrases are different.'); return; }
    if(def.fresh){
      if(!fresh){ this.setAdminPassError('Enter the new passphrase.'); return; }
      if(fresh!==fresh2){ this.setAdminPassError('The two new passphrases are different.'); return; }
      if(fresh===pass){ this.setAdminPassError('The new passphrase is the same as the current one.'); return; }
    }
    this.setAdminPassError('');
    this.wipeAdminPass();
    const kind=p.kind, retain=this.state.backupRetain||14;
    const call=()=>kind==='test'?admin.testBackup(this.model,pass):kind==='backup'?admin.backupVault(this.model,pass,retain):kind==='rotate'?admin.rotateRootKey(this.model,pass):kind==='passphrase'?admin.changePassphrase(this.model,pass,fresh):admin.runDoctor(this.model,{apply:true,rebuildRegistry:true,passphrase:pass});
    const r=await this.runAdmin(def.op,call,{field:'adminPass',inlineRendered:true});
    if(!r.ok){ if(r.route&&r.route.route==='presence')this.closeAdminPass(); return; } // refused for lack of presence: nothing changed, nothing to retry here
    if(kind==='backup'){ this.admSet({backup:r.value,last:'backup',prompt:null},{dialog:null}); this.notify('success','Backup written.'); if(this.state.overlay==='tidy')this.checkVault(); }
    else if(kind==='test')this.admSet({backupTest:r.value,prompt:null},{dialog:null});
    else if(kind==='rotate'||kind==='passphrase'){
      // The new recovery code is shown once.  Nothing reads the model after this call: a rotation whose last step is still pending locks the vault.
      // (A passphrase change is that rotation under the new passphrase, ADR-156: the same dialog, the same "never kept".)
      this.admSet({recovery:{code:r.value.recoveryCode,pending:!!r.value.completionPending,nodes:r.value.nodesRewrapped,saved:false,kind},last:kind,prompt:null},{dialog:'recovery'});
      this.focusLater('[data-screen-label="New recovery code"] input');
      if(kind==='passphrase')this.notify('success','Passphrase changed. Use the new one from now on.');
      // ADR-165 review P1-4: a rotation that could not seal the new passphrase file turned the machine lock OFF.  Said, never silent.
      if(r.value.machineLockRemoved)this.notify('warn','The machine lock is off now: the new passphrase file could not be sealed to this Mac ('+String(r.value.machineLockRemoved).slice(0,200)+'). Turn it on again here once the cause is fixed.');
      this._mlAsked=false;
    } else {
      const {readbackError,...doctor}=r.value;
      this.admSet({doctor,last:'doctor',prompt:null},{dialog:null});
      if(readbackError)this.savedButNotRefreshed(readbackError,'Registry rebuilt.'); // rebuilt; the graph on screen has not caught up
      else this.notify('success','Registry rebuilt.');
    }
  },
  dismissRecovery(){ this.admSet({recovery:null},{dialog:null}); },

  /** Copy a donation address (not a secret).  Says "copied" only when the clipboard write actually succeeded: the address is the one thing a clipboard hijacker targets, so a silent failure is worse than a visible one. */
  copyDonateAddress(addr){
    const done=(ok)=>{
      clearTimeout(this._donateT);
      this.setState({donateCopied:ok,donateCopyFailed:!ok});
      this._donateT=setTimeout(()=>this.setState({donateCopied:false,donateCopyFailed:false}),ok?1500:6000);
      if(!ok)this.notify('error','Could not copy the address. Select it and copy it by hand.');
    };
    try{ admin.copyPlainText(addr).then(()=>done(true),()=>done(false)); }
    catch(x){ done(false); }
  },

  // ─────────────── what the screens bind to ───────────────
  /** The result panel of the Operations overlay: what the last operation said, and what can be done about it. */
  opsResult(a){
    const lines=[], actions=[];
    const line=(text,tone)=>lines.push({text,tone:tone||'var(--ash)'});
    let title='';
    if(a.last==='verify'&&a.verify){
      const v=a.verify; title='Verify integrity';
      line(v.ok?`ok · ${plural(v.nodesChecked,'node')} checked`:`${plural(v.errors.length,'problem')} in ${plural(v.nodesChecked,'node')} checked`,v.ok?'var(--bone)':'var(--danger-fg)');
      v.errors.forEach((p)=>line(`${p.node?this.labelOf(p.node):'vault'}: ${p.detail}`,'var(--danger-fg)'));
      v.warnings.forEach((p)=>line(`warning · ${p.node?this.labelOf(p.node):'vault'}: ${p.detail}`,'var(--warn)'));
    } else if(a.last==='doctor'&&a.doctor){
      const d=a.doctor; title=d.applied?'Doctor · applied':d.purge?'Doctor · purge expired seals':'Doctor · checked';
      const bad=d.unfixable.length>0;
      const checked=typeof d.nodesChecked==='number'?` · ${plural(d.nodesChecked,'project')} checked`:'';
      // "Nothing needs fixing" only when nothing is wrong: a secret file that is missing or altered is not a fix, and still a problem (ADR-192).
      line(d.applied?`${plural(d.fixCount,'fix','fixes')} applied`:d.fixCount?`${plural(d.fixCount,'fix','fixes')} would be applied`:bad?`${plural(d.unfixable.length,'problem')} the doctor cannot fix${checked}`:`nothing needs fixing${checked}`,bad&&!d.fixCount?'var(--danger-fg)':'var(--bone)');
      d.fixes.forEach((f)=>line(`${f.node?this.labelOf(f.node):'vault'} · ${f.type}${/expired-seal$/.test(f.type)?` · ${f.sealedAt?'sealed '+fmtDateTime(f.sealedAt)+' · ':''}the retained original ${d.applied?'was removed for good':'would be removed for good'}`:''}`));
      d.unfixable.forEach((p)=>line(`cannot fix · ${p.node?this.labelOf(p.node):'vault'}: ${p.detail}`,'var(--danger-fg)'));
      (d.warnings||[]).forEach((p)=>line(`warning · ${p.node?this.labelOf(p.node):'vault'}: ${p.detail}`,'var(--warn)'));
      if(d.unfixable.some((p)=>p.node))line('A missing or altered secret comes back from a backup: restore one into an empty folder, or put the entry in again.');
      if(!d.applied&&d.fixCount>0)actions.push({label:`Apply ${plural(d.fixCount,'fix','fixes')}`,go:()=>this.doDoctor(true,d.purge)});
      if(d.unfixable.some((p)=>!p.node))actions.push({label:'Rebuild registry…',go:()=>this.openAdminPass('rebuild')});
    } else if(a.last==='backup'&&a.backup){
      title='Back up vault';
      line(`written to ${a.backup.path}`,'var(--bone)');
      if(a.backup.outsideVaultFolder)line('the machine lock is on, so the archive is kept outside the vault folder: no copy of the folder carries it. It opens with the backup passphrase and the vault passphrase alone, without the device key, so keep any copy of it as safe as the vault.');
      line(`${plural(a.backup.pruned,'older archive')} removed · keeping ${a.backup.retain}`);
    } else if(a.last==='passphrase'){
      title='Change passphrase';
      line('The passphrase was changed and the root key replaced. The new recovery code was shown once.','var(--bone)');
    } else if(a.last==='rotate'){
      title='Rotate root key';
      line('The root key was replaced. The new recovery code was shown once.','var(--bone)');
    } else if(a.last==='report'&&a.report){
      title='Audit report · last 30 days';
      line(`${plural(a.report.rows.length,'denied or grant record')} in the ${plural(a.report.read,'record')} read`,'var(--bone)');
      a.report.rows.forEach((r)=>line(`${fmtTime(r.timestamp)} · ${r.action}${r.decision?' · '+r.decision:''} · ${r.node?this.labelOf(r.node):'vault'} · ${who(r.actor)}`,r.decision==='deny'?'var(--danger-fg)':'var(--ash)'));
    }
    return {show:lines.length>0,title,lines,actions};
  },
  rvSettings(c){
    const {btn, e, nodeOpts, s, set, v} = c;
    const a=this.adm(), busy=!!a.busy;
    // settings
    const {section,more}=sectionOf(s);
    const nav=SECTIONS.map(([id,label])=>({label,current:section===id?'true':'false',bg:section===id?'var(--steel-3)':'transparent',go:()=>this.openSection(id)}));
    // Operations that exist in beta.1.  merge, re-key, export, import and purge are not part of this release (design-upstream/PROVENANCE.md).
    const op=(name,desc,label,run)=>({name,desc,label,run,disabled:busy});
    const opsRows=[
      // docs/25 §7: one line for what used to be Verify integrity, Doctor and Tidy up.
      op('Check-up','Checks this installation, every secret file and your entries. Changes nothing; never shows a value.','Check now',()=>this.openCheckup()),
      op('Doctor with purge','Also lists the seals older than 7 days; Apply then removes their retained originals. Irreversible; a plain Doctor run never does this.','Preview purge',()=>this.doDoctor(false,true)),
      op('Back up vault','Encrypted archive in the vault’s backups folder, or in CredMgr’s state folder while the machine lock is on.','Back up…',()=>this.openAdminPass('backup')),
      op('Rotate root key','A new root key and a new recovery code. Asks for Touch ID.','Rotate…',()=>this.openAdminPass('rotate')),
      op('Audit report','Denied requests and grant changes, last 30 days.','Run',()=>this.doAuditReport())
    ];
    const res=this.opsResult(a);
    // audit
    const auditRows=(a.audit||[]).map((r)=>{
      const what=r.node?`${this.labelOf(r.node)}${r.entry?' · '+this.entryNameOf(r.node,r.entry):''}`:'—';
      return {time:fmtTime(r.timestamp),op:r.action,what,who:who(r.actor),whoTitle:r.actor,opColor:r.decision==='deny'?'var(--danger-fg)':/reveal/.test(r.action)?'var(--warn)':'var(--ash)',open:()=>this.openAuditRecord(r.id)};
    });
    const auditNote={idle:'',loading:'reading the audit trail…',ready:auditRows.length?`${plural(auditRows.length,'record')}, newest first`:'',error:'the audit trail could not be read',...(DEMO_BUILD?{preview:'the audit trail needs the CredMgr app (this preview has no broker)'}:{})}[a.auditState]||'';
    const dIdx=Math.min(s.donateChainIdx||0,DONATE_CHAINS.length-1);
    const activeChain=DONATE_CHAINS[dIdx];
    const donateTabs=DONATE_CHAINS.map((c2,i)=>({short:c2.short,bg:i===dIdx?'var(--bone)':'transparent',fg:i===dIdx?'var(--night)':'var(--bone)',go:()=>this.setState({donateChainIdx:i})}));
    const [dB,dF]=btn(e.theme==='dark'),[lB,lF]=btn(e.theme==='light');
    const [coB,coF]=btn(e.colour==='off'),[cnB,cnF]=btn(e.colour==='on'),[caB,caF]=btn(e.colour==='auto');
    // grant dialog
    const g=s.grant;
    const grantScope=['read','reveal','notes'].filter((k)=>g.caps[k]);
    const grantSaveDisabled=busy||g.reason.trim().length<8||g.from===g.to||!grantScope.length;
    const grantNeeds=busy?'':grantMissing(g,grantScope); // why Create grant is dimmed: a dimmed button that does not say why looks like a button that does nothing
    // the second factor: what this session can honestly say
    const gate=this.model.gateConfirmed, gateKnown=this.model.gateKnown;
    const goff=s.gateOff;
    const gf=s.gateFlow, gfs=gf&&s.dialog==='gateEnrol'?gf.step:'';
    const gateErrorText=gf&&gf.reason==='gate_not_enrolling' ? 'No enrolment is in progress any more. Try again.'
      : 'The second factor could not be prepared'+(gf&&gf.reason?' ('+gf.reason+')':'')+'. Try again.';
    // the passphrase prompt
    const p=a.prompt, pd=p?PROMPTS[p.kind]:null;
    const rec=a.recovery;
    // Touch ID (ADR-098, ADR-156): what this Mac's Secure Enclave allows, from presence.status (the probe when the status did not say), and the plain-words protection line.
    const tch=s.touch, tchUnlock=!!(tch&&tch.status&&tch.status.touchIdUnlock);
    const tchKeys=tch&&tch.status&&Array.isArray(tch.status.enrolled)?tch.status.enrolled.length:0, tchOn=tchUnlock||tchKeys>0; // a key alone is still asked for (ADR-192)
    const tchLost=tchKeys>0&&!!tch.probe&&!tch.probe.keyOnThisMac, tchHalf=tchOn&&!tchLost&&!(tchUnlock&&tchKeys>0);
    const enclave=tch&&tch.probe?(tch.status&&typeof tch.status.secureEnclave==='boolean'?tch.status.secureEnclave:!!tch.probe.secureEnclave):null;
    const noEnclave=enclave===false;
    const protection=enclave===null?'':noEnclave?'Protected by your passphrase only; this Mac has no Secure Enclave.':tchLost?'Protected by your passphrase. This vault also asks for a Touch ID key that is not on this Mac.':tchUnlock?'Protected by your passphrase, plus Touch ID on this Mac.':'Protected by your passphrase only. Touch ID is not set up on this Mac.';
    // start at login (ADR-156)
    const la=s.loginAgent, laOn=!!(la&&la.installed), laBusy=!!s.loginAgentBusy;
    const laCaption=!la?'':!la.daemon?'No credmgrd was found beside the app, in /usr/local/bin or in /opt/homebrew/bin. Install it first (RELEASE.md section 3).'
      :laOn?(la.current&&s.brokerStale?'The background service is still the one from before the update. Update restarts it, which locks the vault.':la.current?'credmgrd starts when you log in and is kept running · a launchd agent for your user only, never root · '+la.daemon:'The agent points at another credmgrd. Update points it at '+la.daemon+'.')
      :'Keep credmgrd running: a launchd agent for your user only (never root) starts '+la.daemon+' now and at every login.';
    // the machine lock (ADR-165): the honest tier from keystore.status, never more than a key file on this Mac
    const ml=s.machineLock, mlOn=!!(ml&&ml.bound), mlBusy=!!s.machineLockBusy, mlAsk=s.dialog==='machineLock'?s.machineLockAsk:null;
    const mlAttention=!!(ml&&(ml.damaged||ml.recordDetached||ml.plainWhileBound||(ml.preBindNodes&&ml.preBindNodes.length)||(mlOn&&(!ml.opensHere||ml.syncedFolder||ml.deviceKeyTimeMachineExcluded===false)))); // the chip's warn and danger states: needs the owner: never hidden under More options
    const mlCaption=!ml?'':ml.damaged?'The machine-locked passphrase file is damaged. Lock the vault and open it with your recovery code; that writes it again.'
      // ADR-165 M5: this Mac's record names this folder under another vault id; the broker's words, nothing repaired
      :ml.recordDetached?(ml.warning?String(ml.warning):'This Mac turned the lock on for a vault in this folder under another vault id: vault.id was changed or the folder was put back to an older copy. Nothing was repaired.')
      :ml.plainWhileBound||(ml.preBindNodes&&ml.preBindNodes.length)?(ml.warning?String(ml.warning):'Turning the lock on did not finish. Turn it on again.')
      :mlOn&&!ml.opensHere?'Sealed to a device key this Mac does not hold. Lock the vault and open it with your recovery code to seal it to this Mac.'
      :mlOn?'On · the passphrase file is sealed to a device key file on this Mac (not the Secure Enclave). '+(ml.deviceKeyTimeMachineCovered?'A copy of the vault folder made since then, a Time Machine backup included (the key is kept out of it), opens elsewhere only with the recovery code.':'A copy of the vault folder made since then opens elsewhere only with the recovery code.'+(ml.deviceKeyTimeMachineExcluded!=null?' Time Machine backups may hold this device key (it was made before it was kept out of Time Machine); turn the lock off and on again to replace it.':''))+' Copies made before, CredMgr backups (kept outside the vault folder while this is on), whole-disk images and a stolen or unlocked Mac are not protected by this.'+(ml.deviceKeyModeOpen?' The key file can be read by other users; it is narrowed the next time it is read.':'')+((ml.deviceKeyTimeMachineExcluded===false||ml.syncedFolder)&&ml.warning?' '+String(ml.warning):'')
      // ADR-174 O-3: a folder another Mac can open (iCloud Drive, Dropbox, ...) is never tied to this one
      :ml.syncedFolder?'This vault folder is in '+String(ml.syncedFolder).slice(0,80)+', which another Mac can open too, so it is not locked to this Mac. Move the vault to a folder that is not synced to turn this on.'
      :!ml.recoveryUnlock?'Needs a recovery code first, so a new Mac can still open the vault: change the passphrase once to set one up.'
      :'Seal the passphrase file to this Mac, so a copy of the vault folder made from then on (a copied directory, a Time Machine backup) does not open on another computer with the passphrase alone. It does not protect a stolen or unlocked Mac, a whole-disk image, or CredMgr backups.';
    // the cross-node anomaly alarm (ADR-156)
    const anomN=this.model.kind==='bridge'?(this.model.anomaliesUnseen||0):0;
    const verifyChip=a.verify?(a.verify.ok?{state:'ok',label:`ok · ${plural(a.verify.nodesChecked,'node')} checked`}:{state:'danger',label:plural(a.verify.errors.length,'problem')}):{state:'',label:'not checked yet'};
    return {
      dlgHelp:s.dialog==='help',
      helpGoAbout:(ev)=>{ev.preventDefault();this.setState({dialog:'about',aboutTab:'main'});},
      // grant dialog (creating one asks for Touch ID; without it set up the broker refuses and nothing changes)
      dlgGrant:s.dialog==='grant',
      grantFrom:g.from,
      grantTo:g.to,
      grantFromLabel:this.labelOf(g.from),
      grantToLabel:this.labelOf(g.to),
      onGrantFrom:(ev)=>{ const nv=ev.target.value; const to=g.to===nv?((nodeOpts.find(o=>o.id!==nv)||{}).id||g.to):g.to; this.setState({grant:{...g,from:nv,to}}); }, // C-2
      onGrantTo:(ev)=>this.setState({grant:{...g,to:ev.target.value}}),
      grantNodeOpts:nodeOpts,
      grantNodeOpts2:nodeOpts.filter(o=>o.id!==g.from),
      grantCaps:[['read','read'],['reveal','reveal values'],['notes','notes']].map(([k,label])=>({label,on:!!g.caps[k],toggle:()=>this.setState({grant:{...g,caps:{...g.caps,[k]:!g.caps[k]}}})})),
      grantReason:g.reason,
      onGrantReason:(ev)=>this.setState({grant:{...g,reason:ev.target.value}}),
      grantSaveDisabled,
      grantNeeds,
      grantNeedsShow:!!grantNeeds,
      confirmGrant:()=>this.doCreateGrant(),
      // the presence notice dialog: a refusal explained, not a Touch ID prompt
      dlgTouch:s.dialog==='touch',
      touchTitle:s.touch?s.touch.title:'',
      touchBody:s.touch?s.touch.body:'',
      touchOk:()=>this.setState({dialog:null,touch:null}),
      // about
      dlgAbout:s.dialog==='about',
      aboutIsMain:s.aboutTab==='main',
      aboutIsDonate:s.aboutTab==='donate',
      aboutIsPrivacy:s.aboutTab==='privacy',
      aboutIsLicenses:s.aboutTab==='licenses',
      aboutFontLicences:FONT_LICENCES.map((f)=>({name:f.name,text:f.text})),
      aboutBuild:typeof __CREDMGR_BUILD_COMMIT__==='string'&&__CREDMGR_BUILD_COMMIT__?__CREDMGR_BUILD_COMMIT__:'unknown', // the commit this bundle was built from (vite.config.ts `define`)
      aboutVersion:s.appVersion||(DEMO_BUILD&&this.model.kind==='demo'?'browser preview':(s.versionFailed?'unknown':'…')),
      goDonate:(ev)=>{ev.stopPropagation();this.setState({aboutTab:'donate'});},
      goPrivacy:(ev)=>{ev.stopPropagation();this.setState({aboutTab:'privacy'});},
      goLicenses:(ev)=>{ev.stopPropagation();this.setState({aboutTab:'licenses'});},
      goAboutMain:set({aboutTab:'main'}),
      donateTabs,
      activeChainName:activeChain.chain,
      activeChainAddress:activeChain.address,
      donateCopyLabel:s.donateCopied?'copied ✓':(s.donateCopyFailed?'copy failed':'copy address'),
      donateCopyAddr:()=>this.copyDonateAddress(activeChain.address),
      ovSettings:s.overlay==='settings',
      ovOps:s.overlay==='ops',
      settingsNav:nav,
      setSecurity:section==='security',
      setProjects:section==='projects',
      setAppearance:section==='appearance',
      setBackup:section==='backup',
      setActivity:section==='activity',
      setMoreOpen:more,
      setMoreLabel:more?'Fewer options':'More options',
      toggleSetMore:()=>this.setState({setSection:section,setMore:!more}),
      adminBusy:busy,
      // security
      autoLockVal:String(s.autoLockMins),
      autoLockOpts:AUTO_LOCK_CHOICES.map((m)=>({value:String(m),label:m===0?'never (warned)':m+' min'})),
      onAutoLock:(ev)=>{const m=+ev.target.value; this.setState({autoLockMins:m},()=>this.armAutoLock());},
      gateChipLabel:gate?'on':gateKnown?'off':'not confirmed',
      gateChipState:gate?'ok':gateKnown?'':'warn',
      gateCaption:gate?'asks for a code from your authenticator app each time you unlock':gateKnown?'off · turn it on to also ask for a code from an authenticator app':'this session cannot tell whether it is on · lock and unlock to see',
      gateActionLabel:gate?'Replace…':'Set up…',
      gateActionDisabled:!!gf||!!(goff&&goff.busy),
      // turning it off (ADR-191): needs a code from the authenticator, so it is offered while it is on, or may be
      gateOffShow:gate||!gateKnown,
      openGateOff:()=>this.openGateOff(),
      dlgGateOff:s.dialog==='gateOff'&&!!goff,
      gateOffCode:goff?goff.code:'',
      onGateOffCode:(ev)=>this.setGateOff({code:cleanFactor(ev.target.value),error:''}),
      onGateOffKey:(ev)=>{ if(ev.key==='Enter'){ ev.preventDefault(); this.confirmGateOff(); } },
      gateOffErrShow:!!(goff&&goff.error),
      gateOffErr:goff?goff.error:'',
      gateOffDisabled:!goff||!!goff.busy||!factorReady(goff.code),
      gateOffLabel:goff&&goff.busy?'Turning off…':'Turn off',
      gateOffConfirm:()=>this.confirmGateOff(),
      gateOffCancel:()=>this.closeGateOff(),
      openGateEnrol:()=>this.openGateEnrol(),
      // the second-factor dialog (src/design/screens/dlg-gate.html)
      dlgGate:s.dialog==='gateEnrol'&&!!gf,
      gateTitle:gf&&gf.node?`a second factor for ${this.labelOf(gf.node)}`:gf&&gf.replacing?'replace the second factor':'set up a second factor',
      gateReplaceNote:!!(gf&&gf.replacing&&gfs!=='codes'),
      gateStepLoading:gfs==='loading',
      gateStepError:gfs==='error',
      gateErrorText,
      gateStepQr:gfs==='qr',
      gateStepCodes:gfs==='codes',
      gateQrPath:gf&&gf.qr?gf.qr.d:'',
      gateQrViewBox:gf&&gf.qr?'0 0 '+gf.qr.size+' '+gf.qr.size:'0 0 1 1',
      gateSecret:gf?gf.secret:'',
      gateTotp:gf?gf.totp:'',
      onGateTotp:(ev)=>{
        const val=ev.target.value.replace(/\D/g,'').slice(0,6);
        this.setGate({totp:val});
        if(val.length===6)setTimeout(()=>{ const g=this.state.gateFlow; if(g&&g.totp===val&&g.step==='qr')this.confirmGateEnrol(); },250); // six digits is a code: send it without a click
      },
      onGateTotpKey:(ev)=>{ if(ev.key==='Enter'){ ev.preventDefault(); this.confirmGateEnrol(); } },
      gateConfirm:()=>this.confirmGateEnrol(),
      gateConfirmDisabled:!gf||!!gf.busy||!/^\d{6}$/.test(gf.totp||''),
      gateConfirmLabel:gf&&gf.busy?'Working…':'Confirm code',
      gateCodes:(gf?gf.codes:[]).map((code)=>({code})),
      gateCodesSaved:!!(gf&&gf.codesSaved),
      onGateCodesSaved:(ev)=>this.setGate({codesSaved:!!ev.target.checked}),
      gateDone:()=>this.finishGateEnrol(),
      gateDoneDisabled:false,
      gateErrShow:!!(s.fieldErrors||{}).gateEnrol,
      gateErr:(s.fieldErrors||{}).gateEnrol||'',
      gateCanCancel:gfs!=='codes'&&!(gf&&gf.busy),
      gateCanRetry:gfs==='error',
      gateStepFactor:gfs==='factor',
      gateFactor:gf&&gfs==='factor'?gf.totp:'',
      onGateFactor:(ev)=>this.setGate({totp:cleanFactor(ev.target.value)}),
      onGateFactorKey:(ev)=>{ if(ev.key==='Enter'){ ev.preventDefault(); this.giveGateFactor(); } },
      gateFactorGo:()=>this.giveGateFactor(),
      gateFactorDisabled:!gf||!!gf.busy||!factorReady(gf.totp),
      gateCancel:()=>this.closeGateEnrol(),
      gateRetry:()=>this.startGateEnrol(),
      gateScrim:()=>this.closeGateEnrol(),
      clipSecsVal:String(s.clipboardClearSecs),
      clipSecsOpts:CLIPBOARD_CHOICES.map((n)=>({value:String(n),label:n+' s'})),
      onClipSecs:(ev)=>this.setState({clipboardClearSecs:+ev.target.value}),
      revealWindowVal:String(s.revealWindowSecs),
      revealOpts:REVEAL_CHOICES.map((n)=>({value:String(n),label:n+' s'})),
      onRevealWindow:(ev)=>this.setState({revealWindowSecs:+ev.target.value}),
      // appearance
      setDark:()=>this.setState({theme:'dark'}),
      setLight:()=>this.setState({theme:'light'}),
      darkBtnBg:dB,
      darkBtnFg:dF,
      lightBtnBg:lB,
      lightBtnFg:lF,
      colourOff:()=>this.setState({colour:'off'}),
      colourOn:()=>this.setState({colour:'on'}),
      colourAuto:()=>this.setState({colour:'auto'}),
      coffBg:coB,
      coffFg:coF,
      conBg:cnB,
      conFg:cnF,
      cautoBg:caB,
      cautoFg:caF,
      colourIsOn:e.colour==='on',
      hueVal:String(e.hue),
      intVal:String(e.intensity),
      onHue:(ev)=>this.setState({hue:+ev.target.value}),
      onIntensity:(ev)=>this.setState({intensity:+ev.target.value}),
      huePresets:[['Vault',198],['Ink',255],['Moss',150],['Rust',30],['Slate',220]].map(([label,h])=>({label,set:()=>this.setState({hue:h,colour:'on'})})),
      toggleGreyscale:()=>this.setState({greyscale:!e.greyscale}),
      gsLabel:e.greyscale?'greyscale on':'greyscale off',
      contrastVal:s.contrastMode,
      onContrast:(ev)=>this.setState({contrastMode:ev.target.value}),
      motionVal:s.motion,
      onMotion:(ev)=>this.setState({motion:ev.target.value}),
      // Both are normally automatic: shown only when an earlier choice (or an agent) changed them, so they can be put back.
      hwAccelShow:s.hwAccel===false,
      greyscaleShow:!!e.greyscale,
      hwAccelOn:s.hwAccel!==false,
      toggleHwAccel:()=>this.setState(st=>({hwAccel:!st.hwAccel})),
      hwAccelLabel:s.hwAccel!==false?'on':'off',
      // Touch ID (ADR-098)
      // ADR-156 (item 7): a Mac without a Secure Enclave sees the row greyed out and why, instead of no row at all.
      touchShow:!!(s.touch&&s.touch.probe),
      touchNoEnclave:noEnclave,
      touchSetupDisabled:!!s.touchBusy||noEnclave,
      touchRowStyle:noEnclave?'opacity:.6':'',
      protectionShow:!!protection,
      protectionLine:protection,
      touchOn:tchOn&&!tchLost,
      touchOff:!tchOn||tchHalf,
      touchSetupLabel:tchHalf?'Finish':'Set up',
      touchRecoverShow:tchKeys>0,
      touchRecover:()=>this.openTouchRecover(),
      dlgTouchRecover:s.dialog==='touchRecover',
      onTouchRecoverPass:(ev)=>{ this._trPass=ev.target.value; },
      onTouchRecoverCode:(ev)=>{ this._trCode=ev.target.value; },
      touchRecoverKey:(ev)=>{ if(ev.key==='Enter'){ ev.preventDefault(); this.submitTouchRecover(); } },
      touchRecoverGo:()=>this.submitTouchRecover(),
      touchRecoverCancel:()=>this.closeTouchRecover(),
      touchRecoverBusy:!!s.touchRecoverBusy,
      touchRecoverLabel:s.touchRecoverBusy?'Removing…':'Remove the key',
      touchRecoverErr:(s.fieldErrors||{}).touchRecover||'',
      touchBusy:!!s.touchBusy,
      touchChipLabel:tchLost?'key missing':noEnclave?'unavailable':tchHalf?(tchKeys?'confirmations only':'unlock only'):tchOn?'on':'off',
      touchChipState:tchLost?'danger':noEnclave?'':tchOn&&!tchHalf?'ok':'warn',
      touchCaption:(()=>{
        const t=s.touch; if(!t||!t.probe)return 'Checking what this Mac can do…';
        if(tchLost)return 'This vault asks for a Touch ID key that is not on this Mac (it was set up on another Mac, or this Mac\u2019s key was lost), so grants, moves and other sensitive changes are refused. Remove the lost key with your passphrase and recovery code, then set up Touch ID here.';
        if(noEnclave)return 'This Mac has no Secure Enclave, so Touch ID cannot protect this vault here. Your passphrase and recovery code work as before.';
        const kind=t.probe.biometry==='touchid'?'Touch ID':t.probe.biometry==='faceid'?'Face ID':'your Mac password';
        if(tchHalf&&tchKeys)return kind+' confirms sensitive changes, but does not unlock the vault yet. Finish turns that on; Turn off removes the key.';
        return t.status.touchIdUnlock
          ? 'Unlock with '+kind+' from the Lock screen, and confirm sensitive changes (grants, moving projects, reading sealed entries) with it. The vault key is sealed in this Mac\u2019s Secure Enclave. Your passphrase and recovery code still work.'
          : 'Use '+kind+' to unlock and to confirm sensitive changes. Sets up a key in this Mac\u2019s Secure Enclave. Your passphrase and recovery code keep working.';
      })(),
      touchSetUp:()=>{ if(!noEnclave)this.setTouch(true); },
      touchTurnOff:()=>this.setTouch(false),
      // screen capture (threat T10): turning it OFF asks first; turning it ON does not
      captureProtectionOn:s.captureProtection!==false,
      captureProtectionLabel:s.captureProtection===false?'off':s.captureFailed?'try again':'on',
      captureAllowedShow:s.captureProtection===false||!!s.captureFailed,
      captureAttention:s.captureProtection===false||!!s.captureFailed,
      captureQuiet:s.captureProtection!==false&&!s.captureFailed,
      toggleCaptureProtection:()=>{
        if(this.state.captureProtection!==false&&!this.state.captureFailed){ this.setState({dialog:'captureOff'}); this.focusLater('[data-capture-cancel]'); }
        else { this.setState({captureProtection:true}); this.applyCaptureProtection(true); }
      },
      dlgCaptureOff:s.dialog==='captureOff',
      cancelCaptureOff:()=>this.setState({dialog:null}),
      confirmCaptureOff:()=>{ this.setState({captureProtection:false,dialog:null}); this.applyCaptureProtection(false); },
      // backup and integrity
      openBackupPrompt:()=>this.openAdminPass('backup'),
      retainVal:String(s.backupRetain||14),
      retainOpts:RETAIN_CHOICES.map((n)=>({value:String(n),label:n+' archives'})),
      onRetain:(ev)=>this.setState({backupRetain:+ev.target.value}),
      backupInfoShow:!!a.backup,
      backupInfoText:a.backup?`last backup this session: ${a.backup.path} · ${plural(a.backup.pruned,'older archive')} removed`:'',
      verifyChipLabel:verifyChip.label,
      verifyChipState:verifyChip.state,
      verifyChipStyle:verifyChip.state==='danger'?'color:var(--danger-fg)':'', // the chip's own danger colour is for borders; text needs the readable token
      // nodes (the seal and restore flows are the writes package's)
      settingsNodeRows:v.nodes.filter(n=>n.id!=='global').map(n=>({label:n.label,meta:`${n.kind} · ${n.counts.entries} entries${n.parentId&&n.parentId!=='global'?' · under '+n.parentId:''}`,seal:()=>this.setState({dialog:'seal',sealTarget:n.id,sealTyped:''})})),
      sealedRows:v.sealed.map((r)=>({label:(r.node&&r.node.label)||r.label||r.id,meta:`sealed ${typeof r.sealedAt==='number'&&isFinite(r.sealedAt)&&r.sealedAt>0?fmtDateTime(r.sealedAt).slice(0,10):(r.date||'this session')}${Array.isArray(r.kids)?' · '+plural(r.kids.length,'sub-node'):''} · ${sealWindow(r)}`,restore:()=>this.restoreSealed(r.id)})),
      sealedEmpty:!v.sealed.length,
      // grants
      grantRows:v.grants.map((gr)=>({fromTo:`${this.labelOf(gr.from)} ⇢ ${this.labelOf(gr.to)}${gr.toEntry?' · '+this.entryNameOf(gr.to,gr.toEntry):''}`,scope:gr.scope,expiry:gr.expires==='never'?'never expires':'expires '+gr.expires,reason:gr.reason,revoke:()=>this.doRevokeGrant(gr.id)})),
      grantsEmpty:!v.grants.length,
      openGrantDlg:()=>this.setState(st=>({dialog:'grant',grant:{...st.grant,reason:'',code:''}})),
      closeGrantDlg:()=>this.setState(st=>({dialog:null,grant:{...st.grant,reason:'',code:''}})),
      // maintenance and operations
      openOps:set({overlay:'ops'}),
      opsRows,
      opsResultShow:res.show,
      opsResultTitle:res.title,
      opsResultLines:res.lines,
      opsResultActions:res.actions.map((x)=>({...x,disabled:busy})),
      opsResultHasActions:res.actions.length>0,
      // audit
      auditRows,
      auditNote,
      auditEmpty:a.auditState==='ready'&&!auditRows.length,
      refreshAudit:()=>this.loadAudit(),
      // advanced
      openRotatePrompt:()=>this.openAdminPass('rotate'),
      // the passphrase prompt (backup, rotate root, rebuild registry)
      dlgAdminPass:s.dialog==='adminPass'&&!!pd,
      adminPassTitle:pd?pd.title:'',
      adminPassBody:pd?pd.body:'',
      adminPassLabel:pd?pd.label:'',
      adminPassRepeatShow:!!(pd&&pd.repeat),
      adminPassAction:pd?pd.action:'',
      adminPassError:(s.fieldErrors||{}).adminPass||'',
      onAdminPass:(ev)=>{ this._adminPass=ev.target.value; },
      onAdminRepeat:(ev)=>{ this._adminRepeat=ev.target.value; },
      adminPassKey:(ev)=>{ if(ev.key==='Enter'){ ev.preventDefault(); this.submitAdminPass(); } },
      submitAdminPass:()=>this.submitAdminPass(),
      closeAdminPass:()=>this.closeAdminPass(),
      // the recovery code shown once after a root-key rotation
      dlgRecovery:s.dialog==='recovery'&&!!rec,
      recoveryCode:rec?rec.code:'',
      recoveryNote:rec&&rec.kind==='bind'&&!rec.pending?'The vault is locked to this Mac. Turning it on replaced the root key and every project key, so your previous recovery code no longer works. This code is what opens the vault on another Mac: write it down somewhere safe, away from this computer.':rec&&rec.kind==='passphrase'&&!rec.pending?'Your passphrase is changed. Your previous recovery code no longer works. Write this one down somewhere safe, away from this computer.':rec&&rec.pending?'The rotation committed, but moving the last files into place did not finish. The vault has locked itself; unlocking it again finishes the move. This code is already the live one.':'Your previous recovery code no longer works. Write this one down somewhere safe, away from this computer.',
      recoverySaved:!!(rec&&rec.saved),
      onRecoverySaved:(ev)=>this.admSet({recovery:{...rec,saved:!!ev.target.checked}}),
      dismissRecovery:()=>this.dismissRecovery(),
      recoveryCloseDisabled:!(rec&&rec.saved),
      // change passphrase (ADR-156): Settings → Security, both modes
      passphraseCaption:'change the vault passphrase · this also replaces the root key and your recovery code; the new code is shown once',
      openChangePassphrase:()=>this.openAdminPass('passphrase'),
      adminPassNewShow:!!(pd&&pd.fresh),
      onAdminNew:(ev)=>{ this._adminNew=ev.target.value; },
      onAdminNewRepeat:(ev)=>{ this._adminNewRepeat=ev.target.value; },
      // start at login (ADR-156): Settings → Security, and the broker-down screen
      // the machine lock (ADR-165)
      machineLockAttention:!!ml&&mlAttention,
      machineLockQuiet:!!ml&&!mlAttention,
      machineLockShow:!!ml,
      machineLockOn:mlOn,
      machineLockChipLabel:!ml?'':ml.damaged?'damaged':mlOn?'on · file':'off',
      machineLockChipState:!ml?'':ml.damaged||ml.plainWhileBound||(mlOn&&!ml.opensHere)?'danger':(ml.preBindNodes&&ml.preBindNodes.length)||ml.recordDetached||(mlOn&&ml.syncedFolder)||(mlOn&&ml.deviceKeyTimeMachineExcluded===false)?'warn':mlOn?'ok':'',
      machineLockCaption:mlCaption,
      // An unfinished bind (status says so) is finished by binding again, so the button offers that rather than Unbind.
      machineLockLabel:mlOn&&!(ml.preBindNodes&&ml.preBindNodes.length)?'Unbind…':'Bind…',
      machineLockDisabled:mlBusy||(!mlOn&&!!ml&&(!ml.recoveryUnlock||!!ml.syncedFolder)),
      // The way out of an unfinished bind that cannot be finished: turning it off is always there while it is on.
      machineLockOffShow:mlOn&&!!(ml.preBindNodes&&ml.preBindNodes.length),
      machineLockOff:()=>this.askMachineLock(false),
      machineLockOffDisabled:mlBusy,
      toggleMachineLock:()=>this.askMachineLock(!(mlOn&&!(ml.preBindNodes&&ml.preBindNodes.length))),
      onMachineLockPass:(ev)=>{ this._mlPass=ev.target.value; },
      onMachineLockCode:(ev)=>{ this._mlCode=ev.target.value; },
      onMachineLockRetype:(ev)=>{ this._mlRetype=ev.target.value; },
      // ADR-174 O-5: what turning the lock on asks for beyond the passphrase and the recovery codes
      onMachineLockFactor:(ev)=>{ this._mlFactor=ev.target.value; },
      machineLockFactorShow:mlAsk==='bind'&&!!(ml&&ml.bindProof==='secondFactor'),
      machineLockFactorAgainShow:mlAsk==='confirm'&&!!s.machineLockFactorAgain,
      machineLockProofNote:!ml?'':ml.bindProof==='presence'?'Touch ID is asked for at each step.':ml.bindProof==='secondFactor'?'Your second factor is asked for too: enter a fresh code from your authenticator.':'Without Touch ID or a second factor set up, the passphrase and the recovery code are what prove it is you.',
      machineLockKey:(ev)=>{ if(ev.key==='Enter')this.setMachineLock(mlAsk==='bind'||mlAsk==='confirm'); },
      machineLockError:s.machineLockError||'',
      dlgMachineLock:!!mlAsk,
      machineLockBind:mlAsk==='bind',
      machineLockUnbind:mlAsk==='unbind',
      machineLockConfirmStep:mlAsk==='confirm',
      machineLockNewCode:mlAsk==='confirm'?String(s.machineLockShown||''):'',
      machineLockTitle:mlAsk==='unbind'?'turn off the machine lock?':mlAsk==='confirm'?'write down your new recovery code':'lock this vault to this Mac?',
      machineLockConfirmLabel:mlAsk==='unbind'?'Turn off':mlAsk==='confirm'?'Turn the lock on':'Next',
      machineLockCancelLabel:mlAsk==='unbind'?'Keep it on':'Cancel',
      confirmMachineLock:()=>this.setMachineLock(mlAsk==='bind'||mlAsk==='confirm'),
      cancelMachineLock:()=>this.cancelMachineLock(),
      loginAgentShow:!!la,
      loginAgentOn:laOn,
      loginAgentLabel:laOn?'on':'off',
      loginAgentUpdateShow:laOn&&!!la.daemon&&(!la.current||!!s.brokerStale),
      loginAgentUpdateDisabled:laBusy,
      loginAgentUpdate:()=>la&&la.current?this.restartBroker():this.setLoginAgent(true),
      loginAgentCaption:laCaption,
      loginAgentDisabled:laBusy||!(la&&la.daemon)&&!laOn,
      toggleLoginAgent:()=>this.setLoginAgent(!laOn),
      loginAgentOffAsk:!!s.loginAgentOffAsk&&laOn,
      confirmLoginAgentOff:()=>this.setLoginAgent(false),
      keepLoginAgent:()=>this.setState({loginAgentOffAsk:false}),
      bootLoginAgentShow:!!(la&&la.daemon&&!la.loaded),
      bootLoginAgentLabel:laBusy?'Starting…':'Start the broker at login',
      bootLoginAgentDisabled:laBusy,
      bootLoginAgent:()=>this.setLoginAgent(true,'brokerdown'),
      // the cross-node anomaly alarm (ADR-156): a bar under the header while the owner has not seen it
      anomalyBannerShow:anomN>0&&s.screen==='app',
      anomalyBannerText:(anomN===1?'An agent was blocked after repeated refused requests for a project it cannot reach':'Agents were blocked '+anomN+' times after repeated refused requests for projects they cannot reach')+' (5 refusals in 10 minutes). '+'The audit trail lists them.',
      anomalyAuditShow:true,
      anomalyOpenAudit:()=>this.ackAnomalies(true),
      dismissAnomalyBanner:()=>this.ackAnomalies(false),
    };
  },
};
