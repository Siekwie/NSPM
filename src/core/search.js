// Fast, forgiving search over vault entries. Every keystroke re-ranks the whole vault,
// which is fine for tens of thousands of entries.

import { displayHost } from './domain.js';

function norm(s) {
  return String(s || '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '');
}

/** Score how well `needle` matches `hay` (0 = no match). */
export function scoreText(needle, hay) {
  if (!needle) return 1;
  if (!hay) return 0;
  if (hay === needle) return 100;
  if (hay.startsWith(needle)) return 80;
  const idx = hay.indexOf(needle);
  if (idx > 0) {
    // Word-boundary matches ("hub" in "git hub", "live" in "stripe_live") rank higher.
    return /[\s._@/:-]/.test(hay[idx - 1]) ? 65 : 45;
  }
  // Subsequence ("gthb" -> "github"), penalised by spread.
  let i = 0;
  let first = -1;
  let last = -1;
  for (let j = 0; j < hay.length && i < needle.length; j++) {
    if (hay[j] === needle[i]) {
      if (first < 0) first = j;
      last = j;
      i++;
    }
  }
  if (i < needle.length || needle.length < 2) return 0;
  const spread = last - first + 1 - needle.length;
  return Math.max(5, 30 - spread * 3);
}

const FIELD_WEIGHTS = [
  ['title', 1.0],
  ['host', 0.95],
  ['username', 0.8],
  ['envName', 0.85],
  ['service', 0.75],
  ['tags', 0.7],
  ['notes', 0.25],
];

function haystacks(e) {
  return {
    title: norm(e.title),
    host: norm((e.urls || []).map(displayHost).join(' ')),
    username: norm(e.username),
    envName: norm(e.envName),
    service: norm(e.service),
    tags: norm((e.tags || []).join(' ')),
    notes: norm(e.notes).slice(0, 500),
  };
}

/**
 * Rank entries for a query. Multi-word queries require every word to match somewhere
 * ("github work" finds the GitHub entry with username work@...).
 * Empty query: favourites, then most recently used, then most recently changed.
 */
export function searchEntries(entries, query, { limit = Infinity, now = Date.now(), includeDeleted = false } = {}) {
  const terms = norm(query).split(/\s+/).filter(Boolean);
  const results = [];
  for (const e of entries) {
    if (e.deleted && !includeDeleted) continue;
    let total = 0;
    if (terms.length) {
      const hs = haystacks(e);
      let ok = true;
      for (const t of terms) {
        let best = 0;
        for (const [field, w] of FIELD_WEIGHTS) best = Math.max(best, scoreText(t, hs[field]) * w);
        if (!best) {
          ok = false;
          break;
        }
        total += best;
      }
      if (!ok) continue;
    }
    total += recencyBoost(e, now) + (e.favorite ? 8 : 0);
    results.push({ e, total });
  }
  results.sort((a, b) => b.total - a.total || String(a.e.title).localeCompare(String(b.e.title)));
  return results.slice(0, limit).map((r) => r.e);
}

function recencyBoost(e, now) {
  const used = e.usedAt || e.updatedAt || 0;
  const days = Math.max(0, (now - used) / 86400000);
  const freq = Math.log2(1 + (e.useCount || 0));
  return Math.max(0, 10 - days / 3) + Math.min(6, freq * 1.5);
}
