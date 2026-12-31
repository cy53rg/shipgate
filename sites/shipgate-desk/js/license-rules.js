/** SPDX expression rules shared by the local and live checks. Not legal advice. */

const PERMISSIVE = new Set(["MIT", "MIT-0", "ISC", "0BSD", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "APACHE-2.0", "UNLICENSE", "CC0-1.0", "BLUEOAK-1.0.0", "ZLIB", "WTFPL", "BSL-1.0", "PYTHON-2.0", "PSF-2.0", "AFL-2.1", "AFL-3.0", "ARTISTIC-2.0", "CC-BY-3.0", "CC-BY-4.0", "OFL-1.1", "X11"]);
const RANK = { permissive: 0, weak: 1, unknown: 2, strong: 3, network: 4 };

function classifyId(id) {
  const key = id.toUpperCase().replace(/\+$/, "");
  if (PERMISSIVE.has(key)) return "permissive";
  if (/^(AGPL-|SSPL-)/.test(key)) return "network";
  if (/^GPL-/.test(key)) return "strong";
  if (/^(LGPL-|MPL-|EPL-|CDDL-)/.test(key)) return "weak";
  return "unknown";
}

/** "A OR B" lets you choose, so the easiest wins. "A AND B" needs both, so the strictest wins. */
export function classifyLicense(expression) {
  const tokens = String(expression ?? "").match(/\(|\)|[^\s()]+/g) || [];
  let at = 0;
  const is = (word) => tokens[at]?.toUpperCase() === word;
  const pick = (a, b, best) => ((RANK[a] <= RANK[b]) === best ? a : b);
  const atom = () => {
    if (tokens[at] === "(") {
      at += 1;
      const inner = either();
      if (tokens[at] !== ")") throw new Error("Unbalanced expression");
      at += 1;
      return inner;
    }
    const id = tokens[at];
    if (!id || id === ")" || /^(OR|AND|WITH)$/i.test(id)) throw new Error("Invalid expression");
    at += 1;
    const family = classifyId(id);
    if (!is("WITH")) return family;
    at += 2;
    return family === "strong" ? "weak" : family;
  };
  const both = () => { let left = atom(); while (is("AND")) { at += 1; left = pick(left, atom(), false); } return left; };
  const either = () => { let left = both(); while (is("OR")) { at += 1; left = pick(left, both(), true); } return left; };
  try {
    const family = either();
    return at === tokens.length ? family : "unknown";
  } catch {
    return "unknown";
  }
}
