/**
 * The sections of Settings (ADR-191): six, each with its everyday controls on top and the rest behind one "More options" button.
 * There is one layout for everyone: the Lite and Pro modes are gone.
 */
export const SECTIONS = [
  ['security', 'Security'],
  ['agents', 'Agents'],
  ['projects', 'Projects'],
  ['appearance', 'Appearance'],
  ['backup', 'Backup'],
  ['activity', 'Activity'],
];

/** Section ids from before the merge, still used by links inside the app: [where it is now, whether it sits under More options]. */
const MOVED = {
  nodes: ['projects', false],
  grants: ['projects', false],
  audit: ['activity', false],
  report: ['activity', true],
  maintenance: ['backup', true],
  advanced: ['security', true],
  mode: ['security', false],
  games: ['appearance', true],
};

/** What Settings shows for the state: the section, and whether its More options are open. */
export function sectionOf(state) {
  const id = state.setSection || 'security', moved = MOVED[id];
  const section = moved ? moved[0] : SECTIONS.some(([k]) => k === id) ? id : 'security';
  return { section, more: state.setMore == null ? !!(moved && moved[1]) : !!state.setMore };
}
