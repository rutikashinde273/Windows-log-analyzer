"use strict";
/*
 * Windows Security Event Log Triage Tool
 * --------------------------------------
 * Everything runs locally in the browser. There are no network calls.
 * Uploaded CSV content is untrusted: it is only ever put on the page with
 * textContent / createTextNode, never as HTML.
 *
 * Layout of this file:
 *   1. Constants and settings
 *   2. CSV parsing and field extraction
 *   3. Correlation rules (analyse)
 *   4. Rendering (dashboard, alerts, timeline, table)
 *   5. File handling and event listeners
 */

/* ========== 1. Constants and settings ========== */

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB upload limit
const MAX_EVENT_ID = 65535;              // Windows Event IDs are 16-bit numbers

// Educational defaults. Minutes unless stated otherwise.
const DEFAULTS = {
  threshold: 5,         // failed logons needed to raise Rule 1
  failWindowMin: 10,    // failures must fall inside this window (0 = off)
  successWindowMin: 10, // a success must follow the last failure within this
  privWindowMin: 60     // a group change must follow account creation within this
};

const EVENTS = {
  4624: ["Successful logon", "Informational", "An account logged on successfully. Normal on its own; it matters as context next to other events."],
  4625: ["Failed logon", "Low", "An account failed to log on. One is routine; many in a row deserve a look."],
  4688: ["Process created", "Informational", "A program started. Only recognised as context in this version."],
  4720: ["User account created", "Medium", "A new account was created. Often legitimate administration, but verify it."],
  4726: ["User account deleted", "Low", "An account was deleted. Could be routine clean-up or account manipulation."],
  4728: ["Member added to global group", "Medium", "A user joined a global security group."],
  4732: ["Member added to local group", "Medium", "A user joined a local security group."],
  1102: ["Audit log cleared", "High", "The Security log was cleared. Sometimes maintenance; also a defence-evasion technique."],
  4104: ["PowerShell script block logging", "Informational", "PowerShell script block logging gives visibility into commands run on the endpoint."],
  7045: ["Service installed", "Low", "A new service was installed. Software install or possibly persistence."]
};

// Accepted spellings for each CSV column (compared after normalising the header).
const ALIASES = {
  id: ["eventid", "id"],
  time: ["dateandtime", "timecreated", "date", "time", "timestamp"],
  msg: ["message", "description", "details"],
  src: ["source", "providername", "provider"],
  level: ["level", "leveldisplayname"]
};

const PRIV = /administrators|domain admins|enterprise admins|schema admins|backup operators|account operators|server operators|remote desktop users/i;
const SEV = ["Informational", "Low", "Medium", "High"];

const $ = id => document.getElementById(id);

// Create an element whose text is set safely (never innerHTML).
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

// Module state, replaced on every load.
let all = [];       // parsed events, oldest first
let findings = [];  // alerts produced by analyse()
let admin = [];     // events shown in "Administrative / Privilege Activity"
let timeOK = false; // true only when EVERY event has a readable timestamp

// Read a numeric setting. Blank or out-of-range values fall back to the default.
function readNumber(id, fallback, min) {
  const raw = $(id).value.trim();
  if (raw === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
}

function readSettings() {
  return {
    thr: readNumber("thr", DEFAULTS.threshold, 2),
    failMs: readNumber("win", DEFAULTS.failWindowMin, 0) * 60000,
    succMs: readNumber("swin", DEFAULTS.successWindowMin, 1) * 60000,
    privMs: readNumber("pwin", DEFAULTS.privWindowMin, 1) * 60000
  };
}

/* ========== 2. CSV parsing and field extraction ========== */

// Small RFC-4180-style reader. Handles quoted fields, doubled quotes and
// line breaks inside quotes (Event Viewer messages contain all three).
function parseCSV(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  text = text.replace(/^\uFEFF/, ""); // strip a byte-order mark if present

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } // escaped quote
        else inQuotes = false;
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++; // treat CRLF as one break
      row.push(field);
      field = "";
      if (row.some(x => x.trim())) rows.push(row); // skip blank lines
      row = [];
    } else {
      field += c;
    }
  }
  row.push(field);
  if (row.some(x => x.trim())) rows.push(row);

  return { rows, unterminated: inQuotes };
}

const normHeader = s => s.toLowerCase().replace(/[^a-z0-9]/g, "");

// First capture group of a regex, trimmed, or "" if there is no match.
const grab = (message, re) => {
  const m = re.exec(message);
  return m ? m[1].trim() : "";
};

// Last "Account Name" that is not a machine account (ends in $) or "-".
const lastAcct = message => {
  let m;
  let last = "";
  const re = /Account Name:\s*(\S+)/g;
  while ((m = re.exec(message))) {
    if (!m[1].endsWith("$") && m[1] !== "-") last = m[1];
  }
  return last;
};

/*
 * Strict Event ID validation.
 * Accepts only 1-5 digits (after trimming whitespace) within 0-65535.
 * Rejects things parseInt would let through: "4624abc", "4624.5", "1e3",
 * "-4624", "0x1210", "" and out-of-range numbers. Returns null when invalid.
 */
function parseEventId(raw) {
  const s = String(raw === undefined || raw === null ? "" : raw).trim();
  if (!/^\d{1,5}$/.test(s)) return null;
  const n = Number(s);
  return n <= MAX_EVENT_ID ? n : null;
}

/*
 * Normalise an account name so the same account written differently still
 * matches: "CONTOSO\JDoe", "jdoe@contoso.local" and "CN=JDoe,OU=Users,..."
 * all become "jdoe". Windows account names are not case sensitive.
 * Returns "" for unknown values ("-" or empty).
 */
function accountKey(name) {
  let s = String(name || "").trim();
  if (!s || s === "-") return "";
  const cn = /(?:^|,)\s*CN=([^,]+)/i.exec(s);
  if (cn) s = cn[1];
  s = s.replace(/^.*\\/, "").replace(/@.*$/, "");
  return s.trim().toLowerCase();
}

// Keep only well-formed Windows SIDs such as S-1-5-21-111-222-333-1004.
const cleanSid = s => (/^S-\d-\d+(?:-\d+)+$/i.test(s || "") ? s.toUpperCase() : "");

/*
 * Do two events refer to the same account?
 * A SID is unique and permanent, so if both events carry one it decides.
 * Otherwise fall back to the normalised name. Unknown names never match, so
 * an event with no readable account cannot be linked to anything.
 */
function sameAccount(a, b) {
  if (a.sid && b.sid) return a.sid === b.sid;
  return Boolean(a.key) && a.key === b.key;
}

// Parse a timestamp to UTC milliseconds, or NaN if it cannot be read safely.
// dmy: true = day first, false = month first, null = ambiguous (refuse to guess).
function parseTime(s, dmy) {
  s = (s || "").trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):?(\d{2})?/.exec(s);
  if (m) return Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));

  m = /^(\d{1,2})[\/.-](\d{1,2})[\/.-](\d{4}),?\s+(\d{1,2}):(\d{2}):?(\d{2})?\s*(AM|PM)?/i.exec(s);
  if (m) {
    let hour = +m[4];
    if (m[7]) hour = hour % 12 + (m[7].toUpperCase() === "PM" ? 12 : 0);
    if (dmy === null) return NaN; // day/month order unknown: do not guess
    const day = dmy ? +m[1] : +m[2];
    const month = dmy ? +m[2] : +m[1];
    return Date.UTC(+m[3], month - 1, day, hour, +m[5], +(m[6] || 0));
  }
  return NaN;
}

// Work out day/month order from the whole column. A value such as 25/11/2026
// proves day-first; 11/25/2026 proves month-first; otherwise it is ambiguous.
function detectDMY(values) {
  let dayFirst = false;
  let monthFirst = false;
  for (const s of values) {
    const m = /^(\d{1,2})[\/.-](\d{1,2})[\/.-]\d{4}/.exec((s || "").trim());
    if (!m) continue;
    if (+m[1] > 12) dayFirst = true;
    if (+m[2] > 12) monthFirst = true;
  }
  if (dayFirst && !monthFirst) return true;
  if (monthFirst && !dayFirst) return false;
  return null;
}

// Pull the useful fields out of one event's message text.
function extractFields(ev) {
  const msg = ev.msg;
  ev.ip = grab(msg, /Source Network Address:\s*(\S+)/);
  if (ev.ip === "-" || ev.ip === "::1") ev.ip = "";
  ev.ws = grab(msg, /Workstation Name:\s*(\S+)/);

  switch (ev.id) {
    case 4624: // account that logged on
      ev.acct = grab(msg, /New Logon:[\s\S]*?Account Name:\s*(\S+)/) || lastAcct(msg);
      break;

    case 4625: // account that failed
      ev.acct = grab(msg, /Account For Which Logon Failed:[\s\S]*?Account Name:\s*(\S+)/) || lastAcct(msg);
      break;

    case 4720: // the NEW account, not the administrator who created it
      ev.acct = grab(msg, /New Account:[\s\S]*?Account Name:\s*(\S+)/);
      ev.sid = cleanSid(grab(msg, /New Account:\s*Security ID:\s*(\S+)/));
      ev.by = grab(msg, /Subject:[\s\S]*?Account Name:\s*(\S+)/);
      break;

    case 4728:
    case 4732: {
      // Only the "Member:" section identifies the added account. We deliberately
      // do NOT fall back to the last Account Name: that is the Subject (the admin
      // who made the change) and would link the wrong person.
      const name = grab(msg, /Member:[\s\S]*?Account Name:\s*(\S+)/);
      ev.sid = cleanSid(grab(msg, /Member:\s*Security ID:\s*(\S+)/));
      ev.acct = name && name !== "-" ? name : ev.sid; // show the SID if no name
      ev.group = grab(msg, /Group Name:\s*(.+?)(?:\s+(?:Group Domain|Additional|Subject|Security ID)|$)/);
      ev.by = grab(msg, /Subject:[\s\S]*?Account Name:\s*(\S+)/);
      ev.key = accountKey(name);
      break;
    }

    case 4688:
      ev.acct = grab(msg, /Account Name:\s*(\S+)/);
      ev.proc = grab(msg, /New Process Name:\s*(.+?)(?:\s+(?:Creator|Token|Process Command)|$)/);
      ev.cmd = grab(msg, /Process Command Line:\s*(.+)$/);
      break;

    case 4104: {
      ev.acct = lastAcct(msg) || grab(msg, /User(?: ID)?:\s*(\S+)/);
      // Encoded or obfuscated patterns worth a closer look.
      const m = /(-enc(?:odedcommand)?\b|frombase64string|[A-Za-z0-9+\/]{80,}={0,2})/i.exec(msg);
      ev.obf = m ? m[1].slice(0, 40) : "";
      break;
    }

    default:
      ev.acct = lastAcct(msg);
  }

  // Normalised name for matching (4728/4732 set their own key above).
  if (ev.key === undefined) ev.key = accountKey(ev.acct);
}

// Show an error and clear any previous results so stale data is never displayed.
function fail(msg) {
  all = [];
  findings = [];
  admin = [];
  $("status").textContent = "Error: " + msg;
  $("results").hidden = true;
}

function load(text, name) {
  $("warn").textContent = "";
  const warns = [];

  const { rows, unterminated } = parseCSV(text);
  if (rows.length < 2) return fail("This file has no data rows. Export at least one event as CSV.");

  // Locate columns by their normalised header names.
  const head = rows[0].map(normHeader);
  const idx = {};
  for (const k in ALIASES) idx[k] = head.findIndex(h => ALIASES[k].includes(h));

  if (idx.id < 0) {
    return fail("No Event ID column found. Expected a header such as Event ID, EventID, event_id or Id. Found: " +
      rows[0].slice(0, 8).join(", "));
  }
  if (unterminated) warns.push("The file ended inside a quoted field; the last row may be incomplete.");
  if (idx.msg < 0) {
    warns.push("No Message column found. Events can be counted and classified, but accounts, IPs and group names cannot be read, so correlation is limited.");
  }
  if (idx.time < 0) {
    warns.push("No date column found. Time-window analysis is unavailable and events are treated as newest-first file order.");
  }

  const dmy = idx.time >= 0 ? detectDMY(rows.slice(1).map(r => r[idx.time])) : null;

  all = [];
  let skipped = 0;
  rows.slice(1).forEach((r, n) => {
    const id = parseEventId(r[idx.id]); // strict: digits only, 0-65535
    if (id === null) { skipped++; return; }

    const msg = idx.msg >= 0 ? (r[idx.msg] || "") : "";
    const known = EVENTS[id];
    const ev = {
      n, id, msg,
      raw: idx.time >= 0 ? (r[idx.time] || "") : "",
      t: idx.time >= 0 ? parseTime(r[idx.time], dmy) : NaN,
      type: known ? known[0] : "Not covered by this tool",
      sev: known ? known[1] : "Informational",
      acct: "", key: undefined, sid: "", ip: "", ws: "", group: "", proc: "", cmd: ""
    };
    extractFields(ev);
    all.push(ev);
  });

  if (!all.length) {
    return fail("No rows had a valid numeric Event ID (digits only, 0-65535). Check that the file is an Event Viewer CSV export.");
  }
  if (skipped) warns.push(skipped + " row(s) were skipped because their Event ID was missing or not a valid number.");

  // Time-based correlation is only trusted when EVERY timestamp is readable.
  const unreadable = all.filter(e => isNaN(e.t)).length;
  timeOK = unreadable === 0;
  if (!timeOK && idx.time >= 0) {
    warns.push(unreadable + " of " + all.length +
      " timestamps were missing or ambiguous (day/month order could not be determined). " +
      "Time windows are ignored, events follow file order (newest first), and any correlation is limited to Medium severity.");
  }

  // Oldest first. With no usable times, Event Viewer's newest-first file order is reversed.
  all.sort((a, b) => (timeOK ? a.t - b.t || b.n - a.n : b.n - a.n));

  $("status").textContent = "Parsed " + name + ": " + all.length + " events. Parse successful.";
  $("warn").textContent = warns.join(" ");
  analyse();
  $("results").hidden = false;
  populate();
  render();
}

/* ========== 3. Correlation rules ========== */

// Time range text for an alert, e.g. "10:00 to 10:05" (single time if equal).
const rng = list => {
  const t = list.map(e => e.raw).filter(Boolean);
  if (!t.length) return "";
  return t[0] === t[t.length - 1] ? t[0] : t[0] + " to " + t[t.length - 1];
};

// Is event b later than event a? Uses timestamps when reliable, else file order.
const isAfter = (a, b) => (timeOK ? b.t >= a.t : b.n < a.n);

// Minutes between two events, for plain-English alert text.
const minutesBetween = (a, b) => Math.round((b.t - a.t) / 60000);

/*
 * Best burst of failures for one account: the largest group of failures that
 * fits inside the window. With the window off (or timestamps unreliable) every
 * failure counts. Returns null if it does not reach the threshold.
 */
function pickBurst(list, thr, windowMs, useWindow) {
  if (!useWindow) return list.length >= thr ? list : null;
  let best = [];
  let start = 0;
  for (let i = 0; i < list.length; i++) {
    while (list[i].t - list[start].t > windowMs) start++;
    if (i - start + 1 > best.length) best = list.slice(start, i + 1);
  }
  return best.length >= thr ? best : null;
}

function analyse() {
  const { thr, failMs, succMs, privMs } = readSettings();
  const useFailWindow = timeOK && failMs > 0;
  findings = [];
  admin = [];

  const mk = o => {
    o.score = o.pts.reduce((sum, p) => sum + p[0], 0);
    findings.push(o);
  };
  const by = id => all.filter(e => e.id === id);

  // --- Rules 1 and 2: failed logons, then a success ---
  // Group failures by normalised account so "JDoe" and "jdoe" are one account.
  const failsByAcct = {};
  by(4625).forEach(e => {
    if (e.key) (failsByAcct[e.key] = failsByAcct[e.key] || []).push(e);
  });

  for (const key in failsByAcct) {
    const list = failsByAcct[key];
    const burst = pickBurst(list, thr, failMs, useFailWindow);
    if (!burst) continue;

    const acct = list[0].acct;
    const ips = [...new Set(burst.map(e => e.ip).filter(Boolean))];

    mk({
      name: "Repeated Failed Logons",
      sev: "Medium",
      ids: [4625],
      acct,
      ip: ips.join(", "),
      range: rng(burst),
      seq: "4625 x " + burst.length,
      seen: burst.length + " failed logons for " + acct +
        (useFailWindow ? " within " + failMs / 60000 + " minutes" : "") + ".",
      why: "Repeated authentication failures may indicate password guessing.",
      benign: "A user mistyping a password, or an application using outdated credentials.",
      steps: [
        "Identify the source system",
        "Review the affected account",
        "Check whether the failures were followed by a successful login",
        "Determine whether other accounts were targeted",
        "Review MFA or endpoint telemetry if available"
      ],
      pts: [[10, "Repeated failed logons"]],
      evIdx: burst
    });

    // Rule 2: a success for the same account that follows the LAST failure.
    // With reliable timestamps it must also arrive within the success window.
    // A success before the failures, or long after them, is not linked.
    const last = burst[burst.length - 1];
    const success = by(4624).find(e =>
      sameAccount(e, last) &&
      isAfter(last, e) &&
      (!timeOK || e.t - last.t <= succMs)
    );
    if (!success) continue;

    const sameIp = Boolean(success.ip) && burst.some(e => e.ip === success.ip);
    const strongLink = sameIp || (!success.ip && ips.length === 0);
    // Without trustworthy timestamps the timing cannot be verified, so cap at Medium.
    const sev = timeOK && strongLink ? "High" : "Medium";

    const timing = timeOK
      ? " The success came " + minutesBetween(last, success) + " minute(s) after the last failure (window: " + succMs / 60000 + " minutes)."
      : " Timestamps were unreliable, so the timing could not be checked and severity is limited to Medium.";

    mk({
      name: "Possible Password Guessing Followed By Success",
      sev,
      ids: [4625, 4624],
      acct,
      ip: [...new Set([...ips, success.ip].filter(Boolean))].join(", "),
      range: rng([...burst, success]),
      seq: "4625 x " + burst.length + " → 4624",
      seen: burst.length + " failures followed by a successful logon" +
        (sameIp ? " from the same source IP (" + success.ip + ")" : " (source IP did not match or was missing)") + "." + timing,
      why: "Repeated failures followed by success can mean a password was eventually guessed. " +
        (strongLink ? "The source IP matches, so the link is stronger." : "The link between events is weaker."),
      benign: "The legitimate user eventually typed the correct password.",
      steps: [
        "Verify the source device",
        "Determine whether the source IP is expected",
        "Review post-authentication activity",
        "Check whether other users saw similar failures",
        "Review endpoint or MFA telemetry where available"
      ],
      pts: [[10, "Repeated failed logons"], [20, "Successful login following failures"]],
      evIdx: [...burst, success]
    });
  }

  // --- Rule 3: account created, then added to a group ---
  // The group change must (a) refer to the SAME account (SID if both events
  // have one, otherwise normalised name), (b) come after creation, and
  // (c) fall inside the privilege window when timestamps are reliable.
  const groupEvents = [...by(4728), ...by(4732)];
  by(4720).forEach(created => {
    const matches = groupEvents.filter(g =>
      sameAccount(created, g) &&
      isAfter(created, g) &&
      (!timeOK || g.t - created.t <= privMs)
    );
    if (!matches.length) return;

    // Prefer a privileged group; otherwise the earliest group change.
    const g = matches.find(x => PRIV.test(x.group)) || matches[0];
    const privileged = PRIV.test(g.group);
    const others = matches.length - 1;
    const timing = timeOK
      ? " The group change came " + minutesBetween(created, g) + " minute(s) after creation (window: " + privMs / 60000 + " minutes)."
      : " Timestamps were unreliable, so the timing could not be checked and severity is limited to Medium.";

    mk({
      name: "New Account Granted Privileges",
      sev: timeOK && privileged ? "High" : "Medium",
      ids: [4720, g.id],
      acct: created.acct,
      ip: "",
      range: rng([created, g]),
      seq: "4720 (created) → " + g.id + " (added to " + (g.group || "unknown group") + ")",
      seen: "Account " + created.acct + " was created and then added to " + (g.group || "a group") + "." +
        (others > 0 ? " " + others + " other group change(s) for this account also followed." : "") + timing,
      why: "Creating an account and quickly granting privileges can be legitimate administration, but may indicate persistence or privilege escalation.",
      benign: "An authorised administrator onboarding a new user or service account.",
      steps: [
        "Confirm whether the account creation was authorised",
        "Identify the administrator responsible" + (g.by ? " (" + g.by + " per the log)" : ""),
        "Review activity performed by the account",
        "Check whether the account is still required"
      ],
      pts: [
        [15, "Account created"],
        [25, privileged ? "Privileged group membership change" : "Group membership change"]
      ],
      evIdx: [created, g]
    });
  });

  // --- Rule 4: audit log cleared ---
  by(1102).forEach(e => mk({
    name: "Security Audit Log Cleared",
    sev: "High",
    ids: [1102],
    acct: e.acct,
    ip: "",
    range: rng([e]),
    seq: "1102",
    seen: "The Security audit log was cleared" + (e.acct ? " by " + e.acct : "") + ".",
    why: "This event means the Windows Security audit log was cleared. This can happen during legitimate maintenance, but because attackers may clear logs to remove evidence, it should normally be investigated.",
    benign: "Scheduled maintenance or a documented log reset.",
    steps: [
      "Identify who cleared the log and why",
      "Check for a change ticket",
      "Review events from other sources around that time",
      "Look for activity just before the clear"
    ],
    pts: [[30, "Security log cleared"]],
    evIdx: [e]
  }));

  // --- Optional: encoded or obfuscated PowerShell (4104) ---
  by(4104).filter(e => e.obf).forEach(e => mk({
    name: "Encoded or Obfuscated PowerShell Content",
    sev: "Medium",
    ids: [4104],
    acct: e.acct,
    ip: "",
    range: rng([e]),
    seq: "4104",
    seen: "A PowerShell script block contains an encoded or obfuscated pattern (it includes: " + e.obf + ").",
    why: "PowerShell script block logging can provide valuable visibility into commands and scripts executed on the endpoint. Encoding is sometimes used to hide intent, so it is worth a look.",
    benign: "Management tools, installers and admin scripts often use encoded commands or long base64 data. PowerShell itself is not suspicious.",
    steps: [
      "Read the full script block in Event Viewer",
      "Identify the user and parent process",
      "Check whether a known tool or admin script produced it",
      "Look for related logons or process creation events"
    ],
    pts: [[15, "Encoded or obfuscated pattern in a script block"]],
    evIdx: [e]
  }));

  // --- Rule 5: administrative / privilege activity summary ---
  // Listed together for review; different users are NOT assumed to be related.
  admin = all.filter(e => [4720, 4726, 4728, 4732, 7045, 1102].includes(e.id));
}

/* ========== 4. Rendering ========== */

// Fill a filter drop-down with the distinct values found in the data.
function populate() {
  const fill = (id, label, values) => {
    const select = $(id);
    select.textContent = "";
    select.appendChild(new Option(label, ""));
    [...new Set(values.filter(Boolean))].sort().forEach(v => select.appendChild(new Option(v, v)));
  };
  fill("fid", "All", all.map(e => e.id));
  fill("facc", "All", all.map(e => e.acct));
  fill("fip", "All", all.map(e => e.ip));
  fill("ftype", "All", all.map(e => e.type));
}

// Top-5 counts for the dashboard lists.
const count = (arr, keyFn) => {
  const totals = {};
  arr.forEach(e => {
    const k = keyFn(e);
    if (k) totals[k] = (totals[k] || 0) + 1;
  });
  return Object.entries(totals).sort((a, b) => b[1] - a[1]).slice(0, 5);
};

// Named topCard, not "top": "top" is a reserved browser global.
function topCard(title, list) {
  const d = el("div", "", "card");
  d.appendChild(el("h4", title));
  if (!list.length) d.appendChild(el("p", "None", "muted"));
  const ul = el("ul");
  list.forEach(([k, v]) => ul.appendChild(el("li", k + ": " + v)));
  d.appendChild(ul);
  return d;
}

function render() {
  const n = id => all.filter(e => e.id === id).length;

  // Dashboard cards
  const cards = [
    ["Total events", all.length],
    ["Successful logons", n(4624)],
    ["Failed logons", n(4625)],
    ["Accounts created", n(4720)],
    ["Group membership changes", n(4728) + n(4732)],
    ["Audit-log clearing", n(1102)],
    ["Process creation", n(4688)],
    ["Alerts to investigate", findings.length]
  ];
  const dash = $("dash");
  dash.textContent = "";
  cards.forEach(([label, value]) => {
    const c = el("div", "", "card");
    c.appendChild(el("b", String(value)));
    c.appendChild(document.createTextNode(label));
    dash.appendChild(c);
  });

  const tops = $("tops");
  tops.textContent = "";
  tops.append(
    topCard("Top accounts by events", count(all, e => e.acct)),
    topCard("Top accounts by failed logons", count(all.filter(e => e.id === 4625), e => e.acct)),
    topCard("Most common Event IDs", count(all, e => String(e.id) + " " + e.type))
  );

  // Current filter values
  const q = $("q").value.toLowerCase();
  const F = {
    id: $("fid").value, acc: $("facc").value, sev: $("fsev").value,
    ip: $("fip").value, ty: $("ftype").value
  };
  const eventMatches = e =>
    (!F.id || String(e.id) === F.id) &&
    (!F.acc || e.acct === F.acc) &&
    (!F.sev || e.sev === F.sev) &&
    (!F.ip || e.ip === F.ip) &&
    (!F.ty || e.type === F.ty) &&
    (!q || (e.type + e.acct + e.ip + e.id + e.msg).toLowerCase().includes(q));
  const alertMatches = f =>
    (!F.id || f.ids.map(String).includes(F.id)) &&
    (!F.acc || f.acct === F.acc) &&
    (!F.sev || f.sev === F.sev) &&
    (!F.ip || f.ip.includes(F.ip)) &&
    (!F.ty || f.evIdx.some(e => e.type === F.ty)) &&
    (!q || (f.name + f.acct + f.ip + f.seen).toLowerCase().includes(q));

  // Alert cards, highest severity then score first
  const alertBox = $("alerts");
  alertBox.textContent = "";
  const shown = findings
    .filter(alertMatches)
    .sort((a, b) => SEV.indexOf(b.sev) - SEV.indexOf(a.sev) || b.score - a.score);
  if (!shown.length) {
    alertBox.appendChild(el("p", "No alerts match. Ordinary events are not alerts: most activity in a log is expected.", "muted"));
  }
  shown.forEach(f => {
    const card = el("article", "", "alert " + f.sev);
    card.appendChild(el("h4", f.name));

    const head = el("p");
    head.appendChild(el("span", f.sev, "sev " + f.sev));
    head.appendChild(document.createTextNode(" Investigation score: " + f.score));
    card.appendChild(head);

    [
      ["Events", f.seq],
      ["Account", f.acct || "Unknown"],
      ["Time range", f.range || "Not available"],
      ["Source IP / workstation", f.ip || "Not available"],
      ["Observed activity", f.seen],
      ["Why this matters", f.why],
      ["Possible benign explanation", f.benign]
    ].forEach(([label, value]) => {
      const p = el("p");
      p.appendChild(el("strong", label + ": "));
      p.appendChild(document.createTextNode(value));
      card.appendChild(p);
    });

    card.appendChild(el("strong", "Suggested investigation:"));
    const steps = el("ol");
    f.steps.forEach(s => steps.appendChild(el("li", s)));
    card.appendChild(steps);

    card.appendChild(el("strong", "Score breakdown (educational prioritisation, not a probability):"));
    const pts = el("ul");
    f.pts.forEach(p => pts.appendChild(el("li", "+" + p[0] + " " + p[1])));
    card.appendChild(pts);

    alertBox.appendChild(card);
  });

  // Timeline: every event involved in a visible alert, oldest first
  const timeline = $("timeline");
  timeline.textContent = "";
  const seen = new Set();
  const involved = [];
  shown.forEach(f => f.evIdx.forEach(e => {
    if (!seen.has(e.n)) { seen.add(e.n); involved.push(e); }
  }));
  involved.sort((a, b) => all.indexOf(a) - all.indexOf(b));
  if (!involved.length) timeline.appendChild(el("li", "No noteworthy activity to show.", "muted"));
  involved.slice(0, 100).forEach(e => {
    timeline.appendChild(el("li",
      (e.raw || "no time") + " | " + e.id + " " + e.type +
      (e.acct ? " | " + e.acct : "") + (e.ip ? " | " + e.ip : "")));
  });
  if (!timeOK && involved.length) {
    timeline.appendChild(el("li", "Timestamps were unreliable, so this follows file order.", "muted"));
  }

  // Administrative / Privilege Activity summary
  const adminBox = $("admin");
  adminBox.textContent = "";
  const adminShown = admin.filter(eventMatches);
  adminBox.appendChild(el("p",
    adminShown.length
      ? adminShown.length + " account, privilege, service or log-clearing event(s) appear in this dataset. They are listed together for review; different users are not assumed to be related."
      : "None found in this dataset.",
    "muted"));
  const adminList = el("ul");
  adminShown.forEach(e => adminList.appendChild(el("li",
    (e.raw || "no time") + " | " + e.id + " " + e.type +
    (e.acct ? " | " + e.acct : "") + (e.group ? " | " + e.group : ""))));
  adminBox.appendChild(adminList);

  // Events table (first 500 matches)
  const rows = $("rows");
  rows.textContent = "";
  all.filter(eventMatches).slice(0, 500).forEach(e => {
    const tr = el("tr");
    [e.raw || "-", e.id, e.type, e.sev, e.acct || "-", e.ip || "-"]
      .forEach(v => tr.appendChild(el("td", String(v))));
    rows.appendChild(tr);
  });
}

/* ========== 5. File handling and event listeners ========== */

function readFile(f) {
  if (!f) return;

  // Refuse oversized files BEFORE reading them into memory.
  if (f.size > MAX_FILE_BYTES) {
    const mb = (f.size / (1024 * 1024)).toFixed(1);
    return fail("This file is " + mb + " MB, which is over the " + (MAX_FILE_BYTES / (1024 * 1024)) +
      " MB limit. Export fewer events (for example filter by Event ID, or lower -MaxEvents in the PowerShell command) and try again.");
  }

  const reader = new FileReader();
  reader.onload = () => load(String(reader.result), f.name);
  reader.onerror = () => fail("The file could not be read.");
  reader.readAsText(f);
}

// Re-run the analysis when a setting changes (only if data is loaded).
function reanalyse() {
  if (all.length) { analyse(); render(); }
}

$("file").addEventListener("change", e => readFile(e.target.files[0]));

const drop = $("drop");
["dragover", "dragenter"].forEach(t => drop.addEventListener(t, e => {
  e.preventDefault();
  drop.classList.add("over");
}));
["dragleave", "drop"].forEach(t => drop.addEventListener(t, e => {
  e.preventDefault();
  drop.classList.remove("over");
}));
drop.addEventListener("drop", e => readFile(e.dataTransfer.files[0]));

document.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", () =>
  load(SAMPLES[b.dataset.sample], "Demo Data: " + b.dataset.sample + ".csv")));

["thr", "win", "swin", "pwin"].forEach(id => $(id).addEventListener("change", reanalyse));

$("reset").addEventListener("click", () => {
  $("thr").value = DEFAULTS.threshold;
  $("win").value = DEFAULTS.failWindowMin;
  $("swin").value = DEFAULTS.successWindowMin;
  $("pwin").value = DEFAULTS.privWindowMin;
  reanalyse();
});

["q", "fid", "facc", "fsev", "fip", "ftype"].forEach(id =>
  $(id).addEventListener("input", () => all.length && render()));

// Event ID reference list
const ref = $("ref");
Object.entries(EVENTS).forEach(([id, v]) => {
  ref.appendChild(el("dt", id + " - " + v[0]));
  ref.appendChild(el("dd", v[2]));
});
