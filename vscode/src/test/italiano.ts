import * as fs from "node:fs";
import * as path from "node:path";

import { inglese, type Traduci } from "../lingua";

const TESTI = JSON.parse(
  fs.readFileSync(path.join(__dirname, "..", "..", "l10n", "bundle.l10n.it.json"), "utf8"),
) as Record<string, string>;

/** I messaggi come li legge chi ha VS Code in italiano. */
export const italiano: Traduci = (testo, ...valori) => inglese(TESTI[testo] ?? testo, ...valori);
