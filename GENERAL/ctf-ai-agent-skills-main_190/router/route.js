#!/usr/bin/env node
/**
 * route.js — token-optimized trigger router for the CTF Methodology skill pack.
 *
 * Loads the minified index (triggers.min.json, ~5k tokens for the WHOLE library)
 * and returns the best-matching playbook path(s) for a set of signals. Your agent
 * then loads ONLY that one playbook body (~1.5-2k tokens).
 *
 * Author: Salman Khan  —  https://www.linkedin.com/in/salman0x01/
 * Powering the XHack AI Agent  —  https://xhack.io
 *
 * Usage:
 *   node route.js "port 445 open, kerberoast GetUserSPNs"
 *   node route.js --top 3 "graphql introspection __schema"
 */
const fs = require("fs");
const path = require("path");

const INDEX = path.join(__dirname, "..", "triggers.min.json");
const PRIORITY_WEIGHT = { high: 3, medium: 2, low: 1 };

function loadIndex(p = INDEX) {
  return JSON.parse(fs.readFileSync(p, "utf-8"));
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function scorePlaybook(pb, signalsLc) {
  let hits = 0;
  const matched = [];
  for (const trig of pb.t) {
    const t = trig.toLowerCase();
    let found;
    if (/[ /]/.test(t) || /\d/.test(t)) {
      found = signalsLc.includes(t);
    } else {
      found = new RegExp("(?<![a-z0-9])" + escapeRe(t) + "(?![a-z0-9])").test(signalsLc);
    }
    if (found) { hits++; matched.push(trig); }
  }
  if (!hits) return null;
  return {
    name: pb.n, path: pb.p, priority: pb.pr || "medium",
    hits, matched, _rank: hits * 10 + (PRIORITY_WEIGHT[pb.pr] || 2),
  };
}

function route(signals, top = 1, indexPath = INDEX) {
  const idx = loadIndex(indexPath);
  const s = signals.toLowerCase();
  const results = idx.playbooks.map((p) => scorePlaybook(p, s)).filter(Boolean);
  results.sort((a, b) => b._rank - a._rank);
  if (!results.length) {
    return [{
      name: "global-ctf-methodology",
      path: idx.global_entry || "instructions/_meta/00-global-methodology.md",
      priority: "high", hits: 0, matched: [],
      note: "no trigger match — fell back to global loop",
    }];
  }
  return results.slice(0, top);
}

module.exports = { route, loadIndex };

if (require.main === module) {
  const argv = process.argv.slice(2);
  let top = 1;
  const ti = argv.indexOf("--top");
  if (ti !== -1) { top = parseInt(argv[ti + 1], 10) || 1; argv.splice(ti, 2); }
  const signals = argv.join(" ");
  for (const r of route(signals, top)) {
    delete r._rank;
    console.log(JSON.stringify(r));
  }
}
