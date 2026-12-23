/* Header search, which is also where a command is typed (ADR-195).
   Mixin of the design's logic class: Object.assign'd onto Component.prototype in core.js.  Read-path lane (WP-B).
   Split from the upstream monolith (design-upstream/PROVENANCE.md, ADR-075).

   Node names are matched here, against the model's view.  Entry NAMES come from the broker's `search` op, which applies the
   caller's own list permissions; it runs 150 ms after the last keystroke and an answer for an older term is dropped.  Field
   labels and values are not searched: labels are not exposed and values are never searchable.
   A term that is a number (`1042` or `#1042`) is also looked up as an entry's short reference (`entry.get_by_ref`, rc.2 §1 item 3), and
   the entry it names, if the caller may list it, comes first; a number the broker does not know (or one in a node the caller cannot
   list: the broker answers both the same) adds nothing.
   `tag:x` and `type:wallet` narrow the search at the broker.  An empty box offers Favourites, Expiring and Unused; typing also offers up to
   four matching actions, each of which only opens what its button elsewhere opens. */

import { isSessionEnded, read, searchEntries } from "../../vault/index";
import { SECTIONS } from "./sections.js";
import { ENTRY_TYPES } from "./write.js";

const DEBOUNCE_MS = 150;
const ROWS_MAX = 9;
/** A chip's list is not narrowed by typing, so more of it is shown (the list scrolls). */
const CHIP_ROWS_MAX = 60;
const ACTIONS_MAX = 4;
const CHIPS = [['favourite', 'Favourites'], ['expiring', 'Expiring'], ['unused', 'Unused']];
const CHIP_NONE = { favourite: 'No favourites yet. Press the star on an entry.', expiring: 'Nothing expires in the next 30 days.', unused: 'Every entry has been used.' };

/** `tag:x` and `type:y` taken out of what was typed.  `badType`: a type that does not exist (yet: it may be half typed).  Pure. */
export function parseSearch(text){
  const filter={}, words=[];
  let badType='', pending=false;
  for(const w of String(text||'').trim().split(/\s+/).filter(Boolean)){
    const m=/^(tag|type):(.*)$/i.exec(w);
    if(!m){ words.push(w); continue; }
    const val=m[2].toLowerCase();
    if(!val){ pending=true; continue; }
    if(m[1].toLowerCase()==='tag')filter.tag=val;
    else if(ENTRY_TYPES.includes(val))filter.type=val;
    else badType=val;
  }
  return { term:words.join(' '), filter:Object.keys(filter).length?filter:null, badType, pending };
}

/** The actions whose words match, best first (a label that starts with it), four at most.  Pure. */
export function matchActions(actions,q){
  const t=q.trim().toLowerCase();
  if(t.length<2)return [];
  const score=(a)=>{ const l=a.label.toLowerCase(); return l.startsWith(t)?0:l.split(/\W+/).some((w)=>w.startsWith(t))?1:(a.words||'').split(' ').some((w)=>w.startsWith(t))?2:9; };
  return actions.map((a)=>[score(a),a]).filter(([n])=>n<9).sort((x,y)=>x[0]-y[0]).slice(0,ACTIONS_MAX).map(([,a])=>a);
}

export const searchMethods = {
  /** The search box changed: show what is known now and ask the broker for entry names once typing pauses. */
  onSearchInput(val){
    this.setState({searchQ:val,searchOpen:true,searchChip:null},()=>this.renderGraph());
    clearTimeout(this._searchT);
    const term=val.trim();
    if(!term)return;
    this._searchT=setTimeout(()=>this.runSearch(term),DEBOUNCE_MS);
  },
  async runSearch(term){
    if(!this._mounted)return;
    const p=parseSearch(term);
    if(p.badType||(p.pending&&!p.filter&&!p.term))return; // the box says which types there are; there is nothing to ask yet
    let rows, ref=null;
    const asRef=p.filter?null:read.REF_TERM.exec(term);
    try{
      [rows, ref]=await Promise.all([
        p.filter?read.searchFiltered(this.model,p.term,p.filter).then((r)=>r.hits):searchEntries(this.model,p.term),
        asRef?read.entryByRef(this.model,Number(asRef[1])):Promise.resolve(null)]);
    }
    // An answer for an older term is dropped, EXCEPT one that says the login is gone: that is true whatever was typed since.
    catch(e){ if(this.state.searchQ.trim()===term||isSessionEnded(e))this.routeReadError(e,{op:asRef?'entry.get_by_ref':'search'}); return; }
    if(!this._mounted||this.state.searchQ.trim()!==term)return; // a later keystroke owns the box now
    this.setState({searchHits:{q:term,rows,ref}});
  },
  /** One of the three lists of an empty box; pressed again, it closes. */
  async pickSearchChip(id){
    const cur=this.state.searchChip;
    if(cur&&cur.id===id){ this.setState({searchChip:null}); return; }
    const seq=(this._chipSeq=(this._chipSeq||0)+1);
    this.setState({searchOpen:true,searchChip:{id,rows:null,unknown:false}});
    let rows, unknown=false;
    try{
      if(id==='expiring')rows=await read.expiringEntries(this.model);
      else{ const r=await read.searchFiltered(this.model,'',{[id]:true}); rows=r.hits; unknown=r.usageUnknown; }
    }catch(e){
      if(seq===this._chipSeq)this.setState({searchChip:null});
      if(seq===this._chipSeq||isSessionEnded(e))this.routeReadError(e,{op:id==='expiring'?'entry.expiring':'search'});
      return;
    }
    if(!this._mounted||seq!==this._chipSeq)return;
    this.setState((st)=>st.searchChip&&st.searchChip.id===id?{searchChip:{id,rows,unknown}}:null);
  },
  focusSearch(){ const el=document.querySelector('.cm-searchinput'); if(el){ el.focus(); if(el.select)el.select(); } },
  /** What can be done from the box.  Each opens the same screen as its own button; none changes anything by itself, except Lock. */
  searchActions(){
    const node=()=>{ const n=this.node(this.state.selected); return n?n.id:'global'; };
    const settings=(k)=>()=>this.setState({overlay:'settings',setSection:k,setMore:null});
    return [
      {label:'Add an entry',words:'new create credential',go:()=>this.openAddDlg(node())},
      {label:'Add a note',words:'new create',go:()=>this.openAddDlg(node(),true)},
      {label:'New project',words:'add create node',go:()=>this.setState({dialog:'addNode',newNodeParent:'global',newNodeName:''})},
      {label:'Import a .env file',words:'env add',go:()=>this.openImportDlg(node())},
      {label:'Check now',words:'check-up checkup doctor verify tidy health',go:()=>this.openCheckup()},
      {label:'Back up now',words:'backup save',go:()=>this.openAdminPass('backup')},
      {label:'Lock the vault',words:'close',go:()=>this.lockVault()},
      ...SECTIONS.map(([k,l])=>({label:`Settings: ${l}`,words:`settings ${l.toLowerCase()}`,go:settings(k)})),
    ];
  },
  /** Enter takes the first row; the arrows walk the list. */
  onSearchKey(ev,first){
    if(ev.key==='Enter'){ if(first){ ev.preventDefault(); first(); } return; }
    if(ev.key!=='ArrowDown'&&ev.key!=='ArrowUp')return;
    const items=[...document.querySelectorAll('.cm-searchdrop button')];
    if(!items.length)return;
    ev.preventDefault();
    const i=items.indexOf(document.activeElement);
    if(ev.key==='ArrowUp'&&i<=0){ this.focusSearch(); return; }
    items[ev.key==='ArrowDown'?Math.min(i+1,items.length-1):i-1].focus();
  },
  rvSearch(c){
    const {s, v} = c;
    // search
    const typed=s.searchQ.trim(), p=parseSearch(typed), q=typed.toLowerCase();
    const label=(id)=>{ const n=this.node(id); return n?n.label:id; };
    const orphanId=this.model.orphanNodeId;
    const hits=(q&&s.searchHits&&s.searchHits.q.toLowerCase()===q)?s.searchHits.rows:null; // the broker's answer for exactly this term, if it has come
    const entryRow=(node,id,name,meta)=>({glyph:'⌗',label:name,meta:meta||label(node),go:()=>{this.select(node);this.setState({openEntry:id,searchOpen:false,searchChip:null});}});
    const chip=s.searchOpen&&!q?s.searchChip:null;
    let searchRows=[], doRows=[], max=ROWS_MAX;
    if(s.searchOpen){
      if(chip){
        max=CHIP_ROWS_MAX;
        const day=(t)=>new Date(t*1000).toLocaleDateString();
        searchRows=(chip.rows||[]).filter((r)=>r.node!==orphanId).map((r)=>entryRow(r.node,chip.id==='expiring'?r.entry:r.id,r.name,
          chip.id==='expiring'?`${label(r.node)} · ${r.expired||r.expiresAt*1000<Date.now()?'expired':'expires'} ${day(r.expiresAt)}`:''));
      } else if(!q){ searchRows=[{glyph:'+',label:'Add new',meta:'',go:()=>{const n=this.node(s.selected); this.openAddDlg(n?n.id:'global');}}];
        searchRows.push(...(s.recentNodes||[]).map(nid=>{const n=this.node(nid);return n?{glyph:'○',label:n.label,meta:'recent',go:()=>{this.select(nid);this.setState({searchOpen:false});}}:null;}).filter(Boolean));
      } else {
        const ref=hits&&s.searchHits.ref;
        if(ref) searchRows.push({glyph:'#',label:ref.name,meta:`#${ref.ref} · ${label(ref.node)}`,go:()=>{this.select(ref.node);this.setState({openEntry:ref.entry,searchOpen:false});}});
        const plain=!p.filter&&!p.badType&&!p.pending; // a tag or a type is an entry's: no project has one
        if(plain)for(const n of v.nodes) if(n.label.toLowerCase().includes(q)) searchRows.push({glyph:'○',label:n.label,meta:'node',go:()=>{this.select(n.id);this.setState({searchOpen:false});}});
        if(hits) for(const r of hits){
          if(r.node===orphanId)continue; // sealed items are listed from the orphaned node's own list, below
          if(ref&&r.node===ref.node&&r.id===ref.entry)continue; // already first, as the reference's entry
          searchRows.push(entryRow(r.node,r.id,r.name));
        }
        if(plain)for(const o of v.orphans) if(o.name.toLowerCase().includes(q)) searchRows.push({glyph:'⌗',label:o.name,meta:'orphaned · sealed',go:()=>{this.select('__orphan');this.setState({searchOpen:false});}});
        if(plain)doRows=matchActions(this.searchActions(),typed).map((a)=>({label:a.label,go:()=>{ this.setState({searchOpen:false,searchQ:''}); a.go(); }}));
      }
    }
    const searchMoreCount=Math.max(0,searchRows.length-max);
    searchRows=searchRows.slice(0,max); // B3-4
    const first=searchRows.length?searchRows[0].go:hits!==null&&doRows.length?doRows[0].go:null; // an action never runs ahead of the broker's answer
    const chipDone=!!(chip&&chip.rows);
    const note=p.badType?`No type is called “${p.badType}”. Types: ${ENTRY_TYPES.join(', ')}.`
      :chip&&!chip.rows?'Looking…'
      :chipDone&&chip.unknown?'The usage log on this computer does not go back far enough to say what is unused.'
      :chipDone&&!searchRows.length?CHIP_NONE[chip.id]:'';
    return {
      searchQ:s.searchQ,
      onSearch:(ev)=>this.onSearchInput(ev.target.value),
      onSearchFocus:()=>this.setState({searchOpen:true,vaultMenu:false}),
      onSearchKey:(ev)=>this.onSearchKey(ev,first),
      onSearchListKey:(ev)=>{ if(ev.key!=='Enter')this.onSearchKey(ev,null); },
      searchOpen:s.searchOpen,
      searchChipsShow:s.searchOpen&&!q&&this.model.kind==='bridge',
      searchChips:CHIPS.map(([id,text])=>({label:text,on:chip&&chip.id===id?'true':'false',bg:chip&&chip.id===id?'var(--steel-3)':'none',fg:chip&&chip.id===id?'var(--bone)':'var(--ash)',go:()=>this.pickSearchChip(id)})),
      searchNoteShow:s.searchOpen&&!!note,
      searchNote:note,
      searchRows,
      searchDoShow:doRows.length>0,
      searchDo:doRows,
      searchNone:s.searchOpen&&!!q&&hits!==null&&!searchRows.length&&!doRows.length, // not "Nothing matches" while the broker has not answered yet
      searchMoreShow:searchMoreCount>0,
      searchMoreCount:String(searchMoreCount),
    };
  },
};
