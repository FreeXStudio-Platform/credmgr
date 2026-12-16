/* The licence texts of the bundled typefaces, verbatim, for About -> Licences.  The SIL Open Font Licence 1.1 asks that the text
   travel with the fonts; it ships twice: as files in the app bundle (tauri.conf.json bundle.macOS.files -> Contents/Resources/third_party/fonts)
   and, so a person can read it without leaving the app or the network, here.  The files are the only copy: nothing is retyped. */
import inter from "../../../third_party/fonts/OFL-Inter.txt?raw";
import interTight from "../../../third_party/fonts/OFL-InterTight.txt?raw";
import jetbrainsMono from "../../../third_party/fonts/OFL-JetBrainsMono.txt?raw";

export const FONT_LICENCES = [
  { name: "Inter", text: inter },
  { name: "Inter Tight", text: interTight },
  { name: "JetBrains Mono", text: jetbrainsMono },
];
