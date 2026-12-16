/* Delayed focus moves (register rows T24, T25, T26).  A dialog moves the keyboard to a control a few milliseconds after it opens or re-opens;
   if the user (a fast typist, a paste, a password manager, a test) already reached a text control by then, the late move would pull the
   keyboard back and the next keystrokes would land in the wrong field.  Every such move goes through here so that the rule is one rule. */

const TYPING_INPUTS = new Set(['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'image', 'range', 'color']);

/** True for a control the user types into or picks from: a text-like input, a textarea, a select or an editable element. */
export function isEditable(el){
  if(!el||!el.tagName)return false;
  const tag=String(el.tagName).toLowerCase();
  if(tag==='textarea'||tag==='select')return true;
  if(tag==='input')return !TYPING_INPUTS.has(String(el.type||'text').toLowerCase());
  return !!el.isContentEditable;
}

/**
 * Has the user already put the keyboard in a text control other than `target`?  (Focus on a button, the body or the target itself: no.)
 * When the target sits in a dialog, only a control inside that same dialog counts: a field left focused behind a dialog that has just opened
 * over it (Enter in a passphrase box that opens the next step) must not keep the keyboard out of the new dialog.
 */
export function userAlreadyReached(target){
  const a=typeof document!=='undefined'?document.activeElement:null;
  if(!a||a===target||!isEditable(a))return false;
  const box=target&&typeof target.closest==='function'?target.closest('[role="dialog"]'):null;
  if(box&&typeof box.contains==='function')return box.contains(a);
  return true;
}

/**
 * Move focus to `el` unless the user got to a text control first.  Either way `data-focus-settled` is set where focus is, so a spec can wait
 * for the move to be over.  Returns true when the move was made.
 */
export function focusUnlessReached(el){
  if(!el)return false;
  if(userAlreadyReached(el)){ document.activeElement.setAttribute('data-focus-settled','true'); return false; }
  el.focus(); el.setAttribute('data-focus-settled','true'); return true;
}
