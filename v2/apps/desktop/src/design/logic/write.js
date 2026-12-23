/* Add entry (single, note, bulk), the held-entry tray and its banner, add node, seal and restore.
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.  Write lane (WP-C).

   Every change goes: one bridge call through src/vault/actions/write.ts, then model.refresh of what it touched, then a notice.
   Nothing is written to the view (it is the broker's last word, replaced wholesale); a rejection goes to this.routeError and
   is never swallowed.  What the user typed (a value, a bulk paste) lives in this component's state only while its dialog is
   open: it is cleared on save, on any way of closing the dialog, and on lock (see scheduleEntryFormWipe).  No value is ever
   put in a notice, a log or storage. */

import { decodeQrImageFile, errorCode, isSessionEnded, QR_IMPORT_TEXT, QrImportError, write } from "../../vault/index";
import { fieldName } from "./inspector.js";
import { aboutPatch, aboutProblem } from "./details.js";
import { FIELD_TYPES } from "./fields.js";
import { focusUnlessReached } from "./focus.js";
import { freeNodeId, isShortened, RESERVED_NODE_IDS, slugify } from "../../vault/index";

/** True only in a development or test build, which may run on the in-memory example vault with no broker (see settings.js DEMO_BUILD). Folds to `false` in a release build. */
const DEMO_BUILD = import.meta.env.DEV || import.meta.env.MODE === 'test';
const NEEDS_APP = 'Writing needs the CredMgr app: this page has no broker to write to. Nothing was changed.';
const DEFAULT_ADV = { subShare: true, twofa: true, childRead: false, agentAccess: 'read-write', pn: false };
const BATCH_MAX = 500;
const NO_ABOUT = { description: '', url: '', note: '' };
const GEN = { i: 0, gl: '24', gs: true, gp: false, gb: false };
const PREVIEW_ROWS = 100;
const pad = (n) => String(n).padStart(2, '0');
/** Unix seconds as a local `YYYY-MM-DD HH:MM`. */
const stamp = (secs) => {
  if (typeof secs !== 'number' || !isFinite(secs) || secs <= 0) return '—';
  const d = new Date(secs * 1000);
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
};
/** Kept as a name of this module: the add-node dialog's id builder (src/vault/node-id.ts). */
export { slugify };
const hasControl = (t) => /[\u0000-\u001f\u007f]/.test(t);
const omitErrors = (fe, prefix) => { const out = {}; for (const k in (fe || {})) if (!k.startsWith(prefix)) out[k] = fe[k]; return out; };
const TIER_ORDER = ['low', 'medium', 'high', 'critical'];
/** The broker's entry types, for the one pin a user may put on an entry ("auto" leaves it to inference). */
export const ENTRY_TYPES = ['server', 'database', 'api', 'wallet', 'login', 'ssh', 'certificate', 'token', 'totp', 'env-bundle', 'note', 'other'];
const MASK = '••••••••••••';

export const writeMethods = {
  // ───────────────────────────── how a field is drawn ─────────────────────────────
  // The page keeps NO parser and NO type inference of its own: a paste is parsed and typed by the same Rust code the broker's world uses
  // (`fields_preview`, locally, in the shell), and what the preview shows is what is stored.  Only the colours of a tier live here.
  fieldSensTier(t){ if(t==='private-key'||t==='seed-phrase')return'critical'; if(t==='certificate'||t==='totp-seed'||t==='api-key'||t==='password')return'high'; if(t==='url'||t==='port'||t==='host'||t==='username')return'medium'; return'low'; },
  fieldSensClass(t){return'sens-'+this.fieldSensTier(t);},
  fieldSensBorder(t){const tier=this.fieldSensTier(t);return tier==='critical'?'3px solid var(--danger)':tier==='high'?'3px solid var(--bone)':tier==='medium'?'2px solid var(--mute)':'1px solid var(--faint)';},
  sensBorderFor(sv){return sv==='critical'?'3px solid var(--danger)':sv==='high'?'3px solid var(--bone)':sv==='medium'?'2px solid var(--mute)':'1px solid var(--faint)';},

  // ───────────────────────────── add entry / note ─────────────────────────────
  /**
   * One opener, so no stale note state, stale node or stale secret leaks into the next entry.  A note is an entry of type `note`
   * whose one field is free text: "+ New note" opens the form with that field labelled `note` and the entry type pinned to `note`.
   */
  openAddDlg(nid,note){
    this.setState(st=>({dialog:'addEntry',addNode:nid,addName:'',addMode:'single',bulkText:'',splitSegs:false,typeOverrides:{},singleFields:[{label:note?'note':'',value:''}],addGen:null,addAbout:null,entryTypeOverride:note?'note':null,preview:null,previewBusy:false,addBusy:false,qrRead:false,fieldErrors:omitErrors(st.fieldErrors,'entry.'),searchOpen:false,ctx:null}));
  },
  /**
   * Change the form, then preview what it holds again.  Save stays off until the preview that matches the form has arrived, so a
   * save can never send an earlier keystroke's preview.
   */
  editEntryForm(patch){
    this.setState(st=>({...(typeof patch==='function'?patch(st):patch),previewBusy:true,fieldErrors:omitErrors(st.fieldErrors,'entry.')}),()=>this.schedulePreview());
  },
  schedulePreview(){
    clearTimeout(this._pvT);
    const seq=(this._pvSeq=(this._pvSeq||0)+1);
    this._pvPending=true;
    this._pvT=setTimeout(()=>this.runPreview(seq),120);
  },
  /**
   * The preview of the form, from the shell's own parser and inference (src/vault/actions/write.ts previewPaste / previewRows): no broker
   * call, no login, no audit record.  A pin the user put on a field's type is carried in the rows sent to it; for a paste, a segment with a pin is
   * previewed again from its own fields, so the type, masking, entry type and sensitivity shown are always the shell's answer.  An answer that
   * was overtaken by a later keystroke, or that arrives after the dialog closed, is dropped: it would put what was typed back into the state.
   */
  async runPreview(seq){
    this._pvPending=false;
    if(!this._mounted||this.state.dialog!=='addEntry')return;
    const s=this.state, pins=s.typeOverrides||{};
    const pin=(si,fi)=>pins[si+'.'+fi];
    try{
      let segs=[], hint=false;
      if(s.addMode==='single'){
        const rows=[];
        for(const f of (s.singleFields||[]))if(f.value!=='')rows.push({label:f.label,value:f.value});
        rows.forEach((r,fi)=>{ const t=pin(0,fi); if(t)r.type=t; });
        if(rows.length)segs=(await write.previewRows(this.model,rows)).segments;
      } else if((s.bulkText||'').trim()!==''){
        const p=await write.previewPaste(this.model,s.bulkText,!!s.splitSegs);
        segs=p.segments; hint=p.singleBlobHint;
        for(let si=0;si<segs.length;si++){
          if(!segs[si].fields.some((_,fi)=>pin(si,fi)))continue;
          const rows=write.previewFieldInputs(segs[si]).map((r,fi)=>pin(si,fi)?{...r,type:pin(si,fi)}:r);
          segs[si]=(await write.previewRows(this.model,rows)).segments[0];
        }
      }
      if(seq!==this._pvSeq||this.state.dialog!=='addEntry')return;
      this.setState({preview:{segs,hint,failed:null},previewBusy:false});
    }catch(e){
      if(seq!==this._pvSeq||this.state.dialog!=='addEntry')return;
      this.setState({preview:{segs:[],hint:false,failed:errorCode(e)||'unavailable'},previewBusy:false});
    }
  },
  /** The user pinned (or un-pinned, with "auto") the type of one previewed field.  Pins last until the content next changes. */
  pinFieldType(si,fi,type){
    this.editEntryForm(st=>{ const o={...(st.typeOverrides||{})}; const k=si+'.'+fi; if(type==='auto')delete o[k]; else o[k]=type; return {typeOverrides:o}; });
  },
  /** What Save would send, with the checks the screen needs.  Pure: reads state and the view, writes nothing. */
  entryPlan(){
    const s=this.state, v=this.vault, nid=s.addNode, bulk=s.addMode==='bulk', split=bulk&&!!s.splitSegs;
    const taken=new Set([...(v.entries[nid]||[]).map(e=>e.name.toLowerCase()),...(v.pending||[]).filter(p=>p.node===nid).map(p=>p.name.toLowerCase())]);
    const segs=(s.preview&&s.preview.segs)||[];
    const used=new Set();
    const items=segs.map(seg=>{
      let name;
      if(!split)name=(s.addName||'').trim();
      else{ // each /// segment is ONE entry, named by its first label (else "untitled n"); a repeated name inside the paste gets " 2", " 3"
        const base=Array.from((seg.suggestedName||'untitled').trim()).slice(0,190).join(''); name=base; let k=2; // the broker refuses a name over 200 characters (ADR-093); 190 leaves room for the " 2" suffix
        while(used.has(name.toLowerCase()))name=base+' '+(k++);
        used.add(name.toLowerCase());
      }
      return {name,seg,fields:write.previewFieldInputs(seg),clash:!!name&&taken.has(name.toLowerCase())};
    });
    const tooMany=items.length>BATCH_MAX;
    let disabled=!!s.addBusy||!!s.previewBusy||!items.length||tooMany||items.some(i=>i.clash)||(!split&&!items[0].name)||(!bulk&&!!s.addAbout&&!!aboutProblem(s.addAbout));
    // A page with no shell (a development or test build on its demo data) cannot preview, and cannot write: Save then stays available once
    // something is typed, so that pressing it can say why nothing is saved (see saveNewEntry).
    if(DEMO_BUILD&&this.model.kind!=='bridge'&&!items.length)disabled=!!s.addBusy||!((s.addName||'').trim()||split)||!((s.bulkText||'').trim()||(s.singleFields||[]).some(f=>f.value));
    return {items,tooMany,bulk,split,disabled,nodeLocked:!!(this.node(nid)&&this.node(nid).gate.locked)};
  },
  async saveNewEntry(again){
    if(this._savingEntry)return;
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    const plan=this.entryPlan(); if(plan.disabled)return;
    const s=this.state, nid=s.addNode, bulk=plan.bulk;
    const keepNote=again&&s.entryTypeOverride==='note';
    const pin=s.entryTypeOverride||undefined; // a pin only if the user chose one: the inferred type is never sent back
    const total=plan.items.length;
    this._savingEntry=true;
    this.setState(st=>({addBusy:true,fieldErrors:omitErrors(st.fieldErrors,'entry.')}));
    try{
      let created=0, held=0, partial=null, readback=null, warned='', seedEntry=null, seedCount=0, aboutNote=''; // ADR-111: an entry holding a field that could be a 2FA seed
      const inputs=plan.items.map(it=>({name:it.name,fields:it.fields,entryType:pin}));
      if(total===1){
        const r=await write.createEntry(this.model,nid,inputs[0]);
        if(r.pending)held=1; else created=1;
        readback=r.readbackError||null;
        warned=write.nameWarningText(r);
        if(!r.pending&&write.possibleSeedIds(r).length){ seedEntry=r.entry; seedCount=1; }
        // The entry is written: from here on its details can fail without the entry having failed, and the notice says which.
        const about=!bulk&&s.addAbout?aboutPatch(s.addAbout,NO_ABOUT):{};
        if(Object.keys(about).length)aboutNote=r.pending?' Its details were not kept: add them after you accept it.':await this.addDetails(nid,r.entry,about);
      } else {
        const r=await write.createEntries(this.model,nid,inputs);
        created=r.created.filter(c=>!c.pending).length; held=r.created.filter(c=>c.pending).length;
        if(!r.complete&&r.failed)partial={name:r.failed.name};
        readback=r.readbackError||null;
        warned=write.nameWarningText(r,true);
        seedCount=r.created.filter(c=>!c.pending&&write.possibleSeedIds(c).length).length;
      }
      const done=again&&!partial;
      this._pvSeq=(this._pvSeq||0)+1; clearTimeout(this._pvT);
      this.setState({addName:'',singleFields:[{label:keepNote?'note':'',value:''}],bulkText:'',addGen:null,addAbout:null,entryTypeOverride:keepNote?'note':null,typeOverrides:{},preview:null,previewBusy:false,dialog:done?'addEntry':null,addBusy:false,qrRead:false});
      if(nid!==this.state.selected)this.select(nid); else { this.buildEntryNodes(nid); this.renderGraph(); }
      // "add another": back to the name field, 30 ms later; unless the user is already typing in another control (register row T25: the late move put the
      // next field's text into the name box and left Save off)
      if(done)setTimeout(()=>focusUnlessReached(document.querySelector('.cm-modal-panel input[aria-label="entry name"]')),30);
      if(seedEntry&&!done)this.openEntryDetail(nid,{id:seedEntry}); // the warning and its one-click answer are in the entry's own view
      const many=(n)=>n+(n===1?' entry':' entries');
      let note;
      if(partial)note={kind:'warn',text:`Saved ${many(created+held)} of ${total} in ${nid}; stopped at “${partial.name}”. The rest were not written.`};
      else if(held&&!created)note={kind:'info',flash:true,text:held===1?`Held for review: ${nid} is locked, so the entry waits in the tray. Unlock the node, then accept it.`:`Held for review: ${nid} is locked, so ${many(held)} wait in the tray. Unlock the node, then accept them.`};
      else if(held)note={kind:'success',flash:true,text:`Saved ${many(created)} to ${nid}; ${many(held)} held for review.`};
      else note={kind:'success',text:`Saved ${many(created)} to ${nid}.`};
      // A name the broker accepted but wants noticed (ADR-084): said in the same notice, never blocking.
      if(warned)note={...note,kind:note.kind==='error'?'error':'warn',text:note.text+' '+warned};
      // A field that could be a 2FA seed (ADR-111, issue #40): said in the same notice, never blocking.  A notice never names a label; the entry's own view does.
      if(seedCount&&!partial)note={...note,kind:note.kind==='error'?'error':'warn',text:note.text+(seedCount===1?(seedEntry&&!done?' A field in it could be a 2FA seed: it is open so you can mark it.':' A field in it could be a 2FA seed: open the entry to mark it.'):` ${seedCount} of them have a field that could be a 2FA seed: open them to mark it.`)};
      if(aboutNote)note={...note,kind:note.kind==='error'?'error':'warn',text:note.text+aboutNote};
      if(note.flash)this.pendingFlash(note.text);
      // The broker wrote it; only the re-read failed. The form is already gone (a retry would meet entry_exists), and the notice says so.
      if(readback)this.savedButNotRefreshed(readback,note.text);
      else this.notify(note.kind,note.text);
    }catch(e){
      // A refused call changed nothing (a batch checks every name before it writes). entry_exists on a single entry belongs next to the name.
      const field=errorCode(e)==='entry_exists'&&!bulk?'entry.name':'entry.save';
      this.routeError(e,{op:total===1?'entry.create':'entry.create_batch',node:nid,field,inlineRendered:true});
    }finally{
      this._savingEntry=false;
      this.setState({addBusy:false});
    }
  },
  /** The details typed with a new entry, stored right after it.  Answers what to add to the notice: '' when they were saved. */
  async addDetails(node,entry,patch){
    try{ const r=await write.setAbout(this.model,node,entry,patch); return r.readbackError?' Its details were saved, but the list on screen is out of date.':''; }
    catch(e){ return ' Its details were not saved'+(errorCode(e)?' ('+errorCode(e)+')':'')+': open the entry and use Edit details.'; }
  },
  /** Generate beside a value: made by the broker, shown masked, held only while the dialog is open like anything typed here. */
  async generateForAdd(){
    const g=this.state.addGen;
    if(!g||this._addGenerating)return;
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    this._addGenerating=true;
    try{
      const r=await write.generatePassword(this.model,Number(g.gl),g.gs&&!g.gp,g.gp,g.gb);
      if(this.state.dialog!=='addEntry'||!this.state.addGen)return; // closed meanwhile: the value is dropped
      this.editEntryForm(st=>{ const a=[...st.singleFields]; if(!a[g.i])return {}; a[g.i]={...a[g.i],value:r.value,gen:true,bits:r.entropyBits}; return {singleFields:a,typeOverrides:{},addGen:null}; });
    }catch(e){
      this.routeError(e,{op:'util.generate'});
    }finally{
      this._addGenerating=false;
    }
  },
  /**
   * ADR-160: an authenticator QR code from an image.  The image is decoded in the page (src/vault/qr-import.ts, jsQR, no network) and the
   * otpauth:// URI it holds is put in the first empty value box (or a new field), exactly as if it had been pasted there: the shell's
   * preview types it a 2FA seed and Save sends what it sends for a pasted URI.  Nothing is saved until Save.  The image, its pixels and the
   * URI never reach a notice, the console or storage; an error says only why (QrImportError's code), never what the image held.
   */
  async importQrImage(file){
    if(!file||this._qrBusy||this.state.dialog!=='addEntry')return;
    this._qrBusy=true;
    this.setState(st=>({qrBusy:true,fieldErrors:omitErrors(st.fieldErrors,'entry.qr')}));
    try{
      const uri=await decodeQrImageFile(file,this._qrImageApi);
      if(this.state.dialog!=='addEntry')return; // closed while decoding: the seed is dropped, not put into a form nobody sees
      this.editEntryForm(st=>{
        const fields=[...(st.singleFields||[])];
        const at=fields.findIndex(f=>f.value==='');
        if(at>=0)fields[at]={...fields[at],value:uri}; else fields.push({label:'',value:uri});
        return {addMode:'single',singleFields:fields,typeOverrides:{}};
      });
      this.setState({qrRead:true});
    }catch(e){
      const text=e instanceof QrImportError?e.message:QR_IMPORT_TEXT.unreadable;
      this.setState(st=>({fieldErrors:{...st.fieldErrors,'entry.qr':text},qrRead:false}));
    }finally{
      this._qrBusy=false;
      this.setState({qrBusy:false});
    }
  },
  /** The file input's change: read the one chosen file, then empty the input so the same file can be chosen again. */
  onQrFileChosen(ev){
    const input=ev&&ev.target, file=input&&input.files&&input.files[0];
    if(input)input.value='';
    return this.importQrImage(file);
  },
  /** A drop on the QR zone: the first file only.  preventDefault keeps the webview from opening the image itself. */
  onQrDrop(ev){
    if(ev&&ev.preventDefault)ev.preventDefault();
    const files=ev&&ev.dataTransfer&&ev.dataTransfer.files;
    return this.importQrImage(files&&files[0]);
  },
  entryFormDirty(){ const s=this.state; return !!(s.addName||s.bulkText||s.preview||s.addAbout||s.addGen||(s.singleFields||[]).some(f=>f.value||f.label&&f.label!=='note')); },
  wipeEntryForm(){
    this._pvSeq=(this._pvSeq||0)+1; this._pvPending=false; clearTimeout(this._pvT); // an answer still on its way must not put what was typed back
    this.setState(st=>({addName:'',singleFields:[{label:'',value:''}],addGen:null,addAbout:null,bulkText:'',splitSegs:false,entryTypeOverride:null,typeOverrides:{},preview:null,previewBusy:false,addBusy:false,qrRead:false,fieldErrors:omitErrors(st.fieldErrors,'entry.')}));
  },
  /** What was typed is a secret. It must not outlive its dialog: any close (Cancel, Escape, the scrim, a lock) leaves the form empty. */
  scheduleEntryFormWipe(){
    if(this._wipeQueued||this.state.dialog==='addEntry'||!this.entryFormDirty())return;
    this._wipeQueued=true;
    queueMicrotask(()=>{ this._wipeQueued=false; if(this._mounted&&this.state.dialog!=='addEntry'&&this.entryFormDirty())this.wipeEntryForm(); });
  },

  nodeFormDirty(){ const s=this.state, a=s.addNodeAdv||DEFAULT_ADV; return !!(s.newNodeName||(s.newNodeFolders||['']).some(f=>f)||s.addNodeBusy||a.subShare!==DEFAULT_ADV.subShare||a.twofa!==DEFAULT_ADV.twofa||a.childRead!==DEFAULT_ADV.childRead||a.agentAccess!==DEFAULT_ADV.agentAccess||!!a.pn!==DEFAULT_ADV.pn); },
  /** The advanced choices are security settings: a "2FA on reveal: off" left from one node must never ride into the next. Closing the dialog any way resets the form. */
  scheduleNodeFormReset(){
    if(this._nodeResetQueued||this.state.dialog==='addNode'||!this.nodeFormDirty())return;
    this._nodeResetQueued=true;
    queueMicrotask(()=>{ this._nodeResetQueued=false; if(this._mounted&&this.state.dialog!=='addNode'&&this.nodeFormDirty())this.setState(st=>({newNodeName:'',newNodeFolders:[''],addNodeAdv:{...DEFAULT_ADV},addNodeBusy:false,fieldErrors:omitErrors(st.fieldErrors,'node.')})); });
  },

  /**
   * The broker DID what was asked and only the re-read afterwards failed (`readbackError` on a write action's answer).  This is
   * never "nothing was changed": the notice says what was saved and that the screen is out of date, and the read's own error still
   * goes where the router sends it (the Lock screen for a lost login, the broker-down screen for an unreachable broker).
   */
  savedButNotRefreshed(error,saved){ return this.routeError(error,{op:'refresh',changed:saved}); },

  // ───────────────────────────── held entries: the tray and its banner ─────────────────────────────
  pendingFlash(msg){ clearTimeout(this._pnT); this._pnT=setTimeout(()=>this.setState({pendingNote:''}),3500); this.setState({pendingNote:msg}); },
  /** Open the tray and re-read it: entries can be held by another process (an agent, the CLI) while this window is open. */
  openPending(){ this.setState({dialog:'pending',vaultMenu:false}); return this.refreshTray(); },
  async refreshTray(){
    if(DEMO_BUILD&&this.model.kind!=='bridge')return;
    try{ await write.listPending(this.model); }
    catch(e){ this.routeError(e,{op:'vault.pending_list'}); }
  },
  async actPending(kind,node,entry,name){
    const key=node+'/'+entry;
    if((this.state.pendingBusy||{})[key])return;
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    this.setState(st=>({pendingBusy:{...(st.pendingBusy||{}),[key]:true}}));
    try{
      const r=kind==='accept'?await write.acceptPending(this.model,node,entry):await write.discardPending(this.model,node,entry);
      const msg=kind==='accept'?`“${name}” accepted into ${node}`:`“${name}” discarded`;
      this.pendingFlash(msg);
      if(r.readbackError)this.savedButNotRefreshed(r.readbackError,msg+'.'); // it happened; the tray on screen is out of date
      else this.notify('success',msg+'.');
    }catch(e){
      this.routeError(e,{op:kind==='accept'?'vault.pending_accept':'vault.pending_discard',node,entry});
      if(errorCode(e)==='not_found')this.refreshTray(); // it was already accepted or discarded elsewhere: show the tray as it is now
    }finally{
      this.setState(st=>{ const b={...(st.pendingBusy||{})}; delete b[key]; return {pendingBusy:b}; });
    }
  },
  acceptPending(node,entry,name){ return this.actPending('accept',node,entry,name); },
  discardPending(node,entry,name){ return this.actPending('discard',node,entry,name); },

  // ───────────────────────────── add node ─────────────────────────────
  /** The new node's id, label and folders as the dialog stands, with the reason it cannot be created yet (if any). */
  addNodeInfo(){
    const s=this.state, v=this.vault;
    const label=(s.newNodeName||'').trim();
    const adv=s.addNodeAdv||DEFAULT_ADV;
    // "Hide this node's name" (privateNames): the id must not be made from the name, because every reader who may list the node sees the id.
    // It is chosen once, at creation (an id never changes), so here there is none yet and the name's slug is not checked.
    const priv=!!adv.pn;
    let id=priv?'':slugify(label);
    // A long name is shortened to fit the id, so two different names can meet there: the second gets -2 (a sealed project keeps its id).  The same name twice is still refused below.
    if(id&&isShortened(label)&&!v.nodes.some(n=>n.label===label))id=freeNodeId(id,new Set([...v.nodes,...(v.sealed||[])].map(n=>n.id)));
    let problem='';
    if(label){
      if(priv){ if(label.length>120||hasControl(label))problem='the name must be 1 to 120 characters, with no control characters'; }
      else if(!id)problem='the name needs at least one letter or digit';
      else if(RESERVED_NODE_IDS.includes(id))problem='“'+id+'” is reserved';
      else if(v.nodes.some(n=>n.id===id))problem='a node called "'+id+'" already exists';
      else if(label.length>120||hasControl(label))problem='the name must be 1 to 120 characters, with no control characters';
    }
    const folders=(s.newNodeFolders||[]).map(f=>f.trim()).filter(Boolean);
    const badFolder=folders.find(f=>!(f==='~'||f.startsWith('~/')||f.startsWith('/')));
    return {id,priv,label,folders,problem,badFolder,disabled:!!s.addNodeBusy||!label||!!problem||!!badFolder};
  },
  async confirmAddNode(){
    if(this._creatingNode)return;
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    const info=this.addNodeInfo(); if(info.disabled)return;
    const s=this.state, adv=s.addNodeAdv||DEFAULT_ADV;
    this._creatingNode=true;
    this.setState(st=>({addNodeBusy:true,fieldErrors:omitErrors(st.fieldErrors,'node.')}));
    try{
      const choices={siblingShare:!!adv.subShare,twofaOnReveal:!!adv.twofa,childRead:!!adv.childRead,agentAccess:adv.agentAccess,privateNames:!!adv.pn};
      const id=info.priv?write.opaqueNodeId(new Set(this.vault.nodes.map(n=>n.id))):info.id;
      const out=await write.createNodeWithPolicy(this.model,{id,label:info.label,parentId:s.newNodeParent,workdirs:info.folders},choices);
      if(this.state.tfUntil&&(choices.siblingShare||choices.twofaOnReveal||choices.childRead||choices.agentAccess||choices.privateNames)){ clearInterval(this._tfI); this.setState({tfUntil:0}); } // node.policy ends every elevation at the broker
      this.setState({dialog:null,newNodeName:'',newNodeFolders:[''],addNodeBusy:false});
      this.select(id);
      // The node EXISTS from here on, whatever else went wrong.  If the broker refused part of its settings, ONE notice says which
      // part, why, and what state the node is in (a second refusal must not replace the first, and a node left wider than the
      // user chose must be said to be).  A login that ended meanwhile puts that same text on the Lock screen.
      const report=write.policyReport(info.label,id,choices,out);
      const ended=!!report&&(report.sessionEnded||(!!out.readbackError&&isSessionEnded(out.readbackError)));
      const warned=write.nameWarningText(out); // a name that mixes scripts (ADR-084): accepted, and said so in the same notice
      if(ended)this.lockWith(report.text);
      else{
        const created=`Node “${info.label}” created.`+(warned?' '+warned:'');
        if(out.readbackError)this.savedButNotRefreshed(out.readbackError,created); // only the re-read failed: the node was created
        if(report)this.notify(report.kind,report.text+(warned?' '+warned:''));
        else if(!out.readbackError)this.notify(warned?'warn':'success',created);
      }
    }catch(e){
      // Nothing was created. A rejected name, parent or folder is a malformed_request: say what to check, next to the field.
      if(errorCode(e)==='malformed_request')this.setState(st=>({fieldErrors:{...(st.fieldErrors||{}),'node.save':'The broker did not accept this node. Check the name, the parent, and that every work folder is an existing directory.'}}));
      this.routeError(e,{op:'node.create',node:info.priv?undefined:info.id,field:'node.save'});
    }finally{
      this._creatingNode=false;
      this.setState({addNodeBusy:false});
    }
  },

  // ───────────────────────────── seal and restore ─────────────────────────────
  /** The dialog's facts. The broker seals exactly one node: a node that still has sub-nodes is not offered (it would strand them). */
  sealInfo(){
    const s=this.state, v=this.vault;
    const n=s.sealTarget?this.node(s.sealTarget):null;
    const kids=n?this.children(n.id):[];
    const grants=n?v.grants.filter(g=>g.from===n.id||g.to===n.id):[];
    const blocked=!n?'':n.id==='global'?'The global node cannot be sealed.':kids.length?`Seal its sub-nodes first (${kids.map(k=>k.label).join(', ')}): the broker seals one node at a time.`:n.gate.locked?'This node is locked. Unlock it first: sealing needs its key.':'';
    return {n,kids,grants,blocked,disabled:!n||!!blocked||s.sealTyped!==n.label||!!s.sealBusy};
  },
  async doSeal(){
    if(this._sealing)return;
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    const info=this.sealInfo(); if(info.disabled)return;
    const id=info.n.id, label=info.n.label;
    this._sealing=true; this.setState({sealBusy:true});
    try{
      const r=await write.sealNode(this.model,id);
      this.setState({dialog:null,sealTyped:'',sealTarget:null,sealBusy:false});
      this.select('__orphan');
      const text=`Node “${label}” sealed. Restore it from Settings → Projects within 7 days.`;
      if(r.readbackError)this.savedButNotRefreshed(r.readbackError,text); // sealed for real; the graph on screen has not caught up
      else this.notify('success',text);
    }catch(e){
      this.routeError(e,{op:'node.seal',node:id});
    }finally{
      this._sealing=false;
      this.setState({sealBusy:false});
    }
  },
  async restoreSealed(id){
    const r=this.vault.sealed.find((x)=>x.id===id); if(!r||this._restoring)return; // by id: the list may have changed between the render and the click
    if(DEMO_BUILD&&this.model.kind!=='bridge'){ this.notify('info',NEEDS_APP); return; }
    this._restoring=true;
    try{
      const done=await write.restoreNode(this.model,r.id);
      const text=`Node “${r.label}” restored.`;
      if(done.readbackError)this.savedButNotRefreshed(done.readbackError,text); // restored for real; the node is not in the stale graph, so it is not selected
      else { this.select(r.id); this.notify('success',text); }
    }catch(e){
      this.routeError(e,{op:'node.restore',node:(errorCode(e)==='archive_expired'||errorCode(e)==='not_found')?undefined:r.id}); // an expired archive has no node left to re-read
    }finally{
      this._restoring=false;
    }
  },

  // ───────────────────────────── what the templates read ─────────────────────────────
  rvWrite(c){
    const {nodeOpts, pend, pendN, s, v} = c;
    this.scheduleEntryFormWipe();
    this.scheduleNodeFormReset();
    // The preview is derived from the form: a form that holds something and has no preview yet (the dialog was put in a state from outside,
    // or the first answer is still on its way) gets one.  Once asked it is not asked again until the form changes.
    if(s.dialog==='addEntry'&&!s.preview&&!this._pvPending&&((s.bulkText||'').trim()!==''||(s.singleFields||[]).some(f=>f.value!=='')))this.schedulePreview();
    const fe=s.fieldErrors||{};

    // add entry
    const plan=this.entryPlan();
    const bulk=plan.bulk, split=plan.split;
    const pv=s.preview||{segs:[],hint:false,failed:null};
    const typeOptsFor=(f)=>[{id:'auto',label:'auto: '+f.inferredType},...FIELD_TYPES.map(t=>({id:t,label:t}))];
    let rowBudget=PREVIEW_ROWS, fieldTotal=0, maskedTotal=0, shownFields=0;
    const previewSegs=plan.items.map((it,si)=>{
      const rows=[];
      it.seg.fields.forEach((f,fi)=>{
        fieldTotal++; if(f.masked)maskedTotal++;
        if(rowBudget<=0)return;
        rowBudget--; shownFields++;
        const lines=f.value.split('\n'), nm=fieldName(f,fi);
        rows.push({name:nm,labelNote:f.label?('label: '+f.label):'',display:f.masked?MASK:(lines[0].slice(0,48)+(lines.length>1?' … '+lines.length+' lines':'')),
          vcolor:f.masked?'var(--mute)':'var(--bone)',vspace:f.masked?'.12em':'0',sensBorder:this.fieldSensBorder(f.type),
          typeAria:'type of '+nm,typeVal:f.typeOverridden?f.type:'auto',typeOpts:typeOptsFor(f),onType:(ev)=>this.pinFieldType(si,fi,ev.target.value)});
      });
      return {showHead:split,name:it.name||'(name)',clash:it.clash,entryType:s.entryTypeOverride||it.seg.entryType,rows};
    });
    const topTier=plan.items.reduce((a,it)=>TIER_ORDER.indexOf(it.seg.sensitivity)>TIER_ORDER.indexOf(a)?it.seg.sensitivity:a,'low');
    const clashNames=plan.items.filter(i=>i.clash).map(i=>i.name);
    const single=plan.items[0];
    const nameDup=!split&&!!single&&single.clash;
    const nameErr=fe['entry.name']||(nameDup?'an entry called “'+single.name+'” already exists in '+s.addNode:'');
    const splitErr=split&&clashNames.length?(clashNames.length===1?'“'+clashNames[0]+'” already exists in '+s.addNode+': rename or remove that segment.':clashNames.length+' names already exist in '+s.addNode+' (marked below): rename or remove those segments.'):(plan.tooMany?'A paste holds at most '+BATCH_MAX+' entries.':'');
    const saveErr=fe['entry.save']?(fe['entry.save']+(plan.items.length>1?' Nothing was written.':'')):splitErr;
    const lockedNode=plan.nodeLocked;
    const autoType=plan.items.length?plan.items[0].seg.entryType:'other';
    const previewEmptyText=pv.failed?(pv.failed==='invalid_fields'?'That text could not be previewed: a label is at most 200 characters.':'The preview is not available here. Nothing can be saved.'):'nothing to save yet';

    const ag=s.addGen||GEN, setAg=(p)=>this.setState(st=>({addGen:{...(st.addGen||GEN),...p}}));
    const made=(s.singleFields||[]).find(f=>f.gen);
    const ad=s.addAbout||NO_ABOUT, setAd=(p)=>this.setState(st=>({addAbout:{...(st.addAbout||NO_ABOUT),...p}}));
    const adProblem=!bulk&&s.addAbout?aboutProblem(s.addAbout):'';

    // held entries
    const pendingRows=pend.map(p=>{
      const pn=this.node(p.node), locked=!!(pn&&pn.gate.locked), busy=!!(s.pendingBusy||{})[p.node+'/'+p.id];
      return {node:p.node,name:p.name,type:p.type,sens:p.sensitivity,sensBorder:this.sensBorderFor(p.sensitivity),
        fieldCount:p.fieldCount+(p.fieldCount===1?' field':' fields'),when:stamp(p.created),nodeLocked:locked,disabled:locked||busy,
        accept:()=>this.acceptPending(p.node,p.id,p.name),discard:()=>this.discardPending(p.node,p.id,p.name)};
    });

    // seal
    const si=this.sealInfo(), sealN=si.n;
    const sealLines=sealN?[
      {text:`${sealN.counts.entries} entries (${sealN.counts.totp} 2FA) move to ORPHANED`},
      {text:'their names stay visible; their values become unreadable to every agent and every automated path'},
      {text:'while sealed they can only be opened one at a time with Touch ID (set it up in Settings → Security); restoring the node within 7 days is the easy way back'},
      ...(si.grants.length?[{text:`${si.grants.length} grant${si.grants.length===1?'':'s'} touching this node ${si.grants.length===1?'is':'are'} revoked`}]:[]),
      {text:'you can restore the node for 7 days (Settings → Projects), also after a lock or a restart; after that its key is destroyed'}
    ]:[];

    // add node
    const ni=this.addNodeInfo();
    const adv=s.addNodeAdv||DEFAULT_ADV;
    const folderErr=ni.badFolder?'Work folders must be absolute paths (or start with ~).':'';

    return {
      // add entry
      dlgAddEntry:s.dialog==='addEntry',
      addTitle:s.entryTypeOverride==='note'?'New note':'New entry',
      addNodeLockedNote:lockedNode,
      addNodeLockedText:`${s.addNode} is locked: the entry will be held in the review tray until you unlock the node and accept it. Nothing is written to the node yet.`,
      addNode:s.addNode,
      onAddNode:(ev)=>this.setState({addNode:ev.target.value},()=>this.scheduleSimilar()),
      addNodeOpts:nodeOpts,
      addName:s.addName,
      onAddName:(ev)=>this.setState(st=>({addName:ev.target.value,fieldErrors:omitErrors(st.fieldErrors,'entry.')}),()=>this.scheduleSimilar()),
      addNameOff:split,
      addNameErrShow:!!nameErr,
      addNameErr:nameErr,
      addNameBulkNote:split,
      addSingle:s.addMode==='single',
      addBulk:bulk,
      setSingle:()=>this.editEntryForm({addMode:'single',typeOverrides:{}}),
      setBulk:()=>this.editEntryForm({addMode:'bulk',typeOverrides:{}}),
      singleFields:(s.singleFields||[{label:'',value:''}]).map((f,i,all)=>({label:f.label,value:f.gen?'•'.repeat(Math.min(f.value.length,32)):f.value,gen:!!f.gen,rows:Math.max(1,Math.min(6,f.value.split('\n').length)),
        canGen:s.entryTypeOverride!=='note', genOpen:s.addGen&&s.addGen.i===i?'true':'false', genLabel:f.gen?'Clear':'Generate…', genAria:(f.gen?'clear the generated value':'generate a value')+(i===0?'':' for field '+(i+1)),
        openGen:()=>f.gen?this.editEntryForm(st=>{const a=[...st.singleFields];a[i]={...a[i],value:'',gen:false};return{singleFields:a,typeOverrides:{}};}):this.setState(st=>({addGen:st.addGen&&st.addGen.i===i?null:{...GEN,...(st.addGen||{}),i}})),
        labelAria:i===0?'label (optional)':'label of field '+(i+1), valueAria:i===0?'value':'value of field '+(i+1), removeAria:'remove field '+(i+1), canRemove:all.length>1,
        onLabel:(ev)=>this.editEntryForm(st=>{const a=[...st.singleFields];a[i]={...a[i],label:ev.target.value};return{singleFields:a,typeOverrides:{}};}),
        onValue:(ev)=>this.editEntryForm(st=>{const a=[...st.singleFields];a[i]={...a[i],value:ev.target.value};return{singleFields:a,typeOverrides:{}};}),
        remove:()=>this.editEntryForm(st=>({singleFields:st.singleFields.filter((_,j)=>j!==i),addGen:null,typeOverrides:{}}))})),
      addFormField:()=>this.setState(st=>({singleFields:[...(st.singleFields||[]),{label:'',value:''}],typeOverrides:{}})),
      agShow:!bulk&&!!s.addGen,
      agGl:ag.gl,
      onAgGl:(ev)=>setAg({gl:ev.target.value}),
      agGs:!!(ag.gs&&!ag.gp&&!ag.gb),
      agGsOff: !!ag.gp,
      onAgGs:()=>setAg(ag.gb?{gs:true,gb:false}:{gs:!ag.gs}),
      agGp:!!ag.gp,
      onAgGp:()=>setAg({gp:!ag.gp,gb:false}),
      agGb:!!ag.gb,
      onAgGb:()=>setAg({gb:!ag.gb,gp:false}),
      agMake:()=>this.generateForAdd(),
      agNoteShow:!bulk&&!!made,
      agNote:made?made.value.length+' characters · about '+made.bits+' bits of entropy · shown masked, never copied':'',
      // details, folded (ADR-193)
      adShow:!bulk,
      adOpen:!!s.addAbout,
      adExpanded:s.addAbout?'true':'false',
      adLabel:s.addAbout?'No details':'Add details',
      adToggle:()=>this.setState(st=>({addAbout:st.addAbout?null:{...NO_ABOUT}})),
      adDesc:ad.description,
      onAdDesc:(ev)=>setAd({description:ev.target.value}),
      adUrl:ad.url,
      onAdUrl:(ev)=>setAd({url:ev.target.value}),
      adNote:ad.note,
      onAdNote:(ev)=>setAd({note:ev.target.value}),
      adErrShow:!!adProblem,
      adErr:adProblem,
      // ADR-160: a 2FA seed from a QR-code image
      onQrFile:(ev)=>this.onQrFileChosen(ev),
      onQrDrop:(ev)=>this.onQrDrop(ev),
      onQrDragOver:(ev)=>{ if(ev&&ev.preventDefault)ev.preventDefault(); },
      qrBusy:!!s.qrBusy,
      qrErrShow:!!fe['entry.qr'],
      qrErr:fe['entry.qr']||'',
      qrReadShow:!!s.qrRead&&!fe['entry.qr'],
      bulkText:s.bulkText,
      onBulk:(ev)=>this.editEntryForm({bulkText:ev.target.value,typeOverrides:{}}),
      splitSegs:!!s.splitSegs,
      onSplit:(ev)=>this.editEntryForm({splitSegs:!!ev.target.checked,typeOverrides:{}}),
      blobHintShow:bulk&&!split&&!!pv.hint,
      splitByLine:()=>this.editEntryForm(st=>({bulkText:(st.bulkText||'').split(/\r\n|\r|\n/).filter(l=>l.trim()!=='').join('\n///\n'),typeOverrides:{}})),
      previewSegs,
      previewEmpty:!plan.items.length,
      previewEmptyText,
      previewMoreShow:fieldTotal>shownFields,
      previewMore:'+'+(fieldTotal-shownFields)+' more',
      previewSummary:fieldTotal+(fieldTotal===1?' field':' fields')+' · '+maskedTotal+' masked'+(split?' · '+plan.items.length+(plan.items.length===1?' entry':' entries'):''),
      previewSens:plan.items.length?topTier:'—',
      entryTypeVal:s.entryTypeOverride||'auto',
      entryTypeOpts:[{id:'auto',label:'auto: '+autoType},...ENTRY_TYPES.map(t=>({id:t,label:t}))],
      onEntryType:(ev)=>this.setState({entryTypeOverride:ev.target.value==='auto'?null:ev.target.value}),
      saveLabel:lockedNode?'Hold for review':(plan.items.length>1?'Save '+plan.items.length+' entries':'Save'),
      saveAgainLabel:lockedNode?'Hold and add another':'Save and add another',
      saveDisabled:plan.disabled,
      saveEntry:()=>this.saveNewEntry(false),
      saveEntryAgain:()=>this.saveNewEntry(true),
      addSaveErrShow:!!saveErr,
      addSaveErr:saveErr,

      // the tray and its banner
      dlgPending:s.dialog==='pending',
      pendingRows,
      pendingEmpty:!pendN,
      openPending:()=>this.openPending(),
      refreshPendingTray:()=>this.refreshTray(),
      pendingBannerShow:!!(s.pendingBanner&&pendN&&s.screen==='app'&&s.dialog!=='pending'),
      pendingBannerText:pendN+(pendN===1?' entry is':' entries are')+' waiting for your review',
      dismissPendingBanner:()=>this.setState({pendingBanner:false}),

      // seal
      dlgSeal:s.dialog==='seal',
      sealName:sealN?sealN.label:'',
      sealLines,
      sealNoteShow:!!si.blocked,
      sealNote:si.blocked,
      sealTyped:s.sealTyped,
      onSealTyped:(ev)=>this.setState({sealTyped:ev.target.value}),
      sealDisabled:si.disabled,
      confirmSeal:()=>this.doSeal(),

      // add node
      dlgAddNode:s.dialog==='addNode',
      newNodeName:s.newNodeName,
      onNewNodeName:(ev)=>this.setState(st=>({newNodeName:ev.target.value,fieldErrors:omitErrors(st.fieldErrors,'node.')})),
      newNodeParent:s.newNodeParent,
      onNewNodeParent:(ev)=>this.setState({newNodeParent:ev.target.value}),
      newNodeFolders:(s.newNodeFolders||['']).map((val,i)=>({val,onChange:(ev)=>this.setState(st=>{const a=[...st.newNodeFolders];a[i]=ev.target.value;return{newNodeFolders:a,fieldErrors:omitErrors(st.fieldErrors,'node.')};})})),
      addNodeFolder:()=>this.setState(st=>({newNodeFolders:[...st.newNodeFolders,'']})),
      parentOpts:[{id:'global',label:'global'},...v.nodes.filter(n=>n.depth===1).map(n=>({id:n.id,label:'under: '+n.label}))],
      newNodeDupShow:!!ni.problem,
      newNodeDupMsg:ni.problem,
      newNodeIdShow:ni.priv?(!!ni.label&&!ni.problem):(!!ni.id&&!ni.problem&&ni.id!==ni.label),
      newNodeIdNote:ni.priv?'node id: chosen at random when it is created (the name is not part of it)':'node id: '+ni.id,
      newNodeFolderErrShow:!!folderErr,
      newNodeFolderErr:folderErr,
      addNodeErrShow:!!fe['node.save'],
      addNodeErr:fe['node.save']||'',
      newNodeDisabled:ni.disabled,
      confirmAddNode:()=>this.confirmAddNode(),
      advSubShare:!!adv.subShare,
      onAdvSubShare:()=>this.setState(st=>({addNodeAdv:{...(st.addNodeAdv||DEFAULT_ADV),subShare:!(st.addNodeAdv||DEFAULT_ADV).subShare}})),
      advTwofa:!!adv.twofa,
      onAdvTwofa:()=>this.setState(st=>({addNodeAdv:{...(st.addNodeAdv||DEFAULT_ADV),twofa:!(st.addNodeAdv||DEFAULT_ADV).twofa}})),
      advChildRead:!!adv.childRead,
      onAdvChildRead:()=>this.setState(st=>({addNodeAdv:{...(st.addNodeAdv||DEFAULT_ADV),childRead:!(st.addNodeAdv||DEFAULT_ADV).childRead}})),
      advPn:!!adv.pn,
      onAdvPn:()=>this.setState(st=>({addNodeAdv:{...(st.addNodeAdv||DEFAULT_ADV),pn:!(st.addNodeAdv||DEFAULT_ADV).pn}})),
      advAgentAccess:adv.agentAccess,
      onAdvAgentAccess:(ev)=>this.setState(st=>({addNodeAdv:{...(st.addNodeAdv||DEFAULT_ADV),agentAccess:ev.target.value}})),
    };
  },
};
