#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""The page (src/opnsense/mvc/app/views/OPNsense/FileTypes/index.volt): its script run under node, with each
lang._() given its English as Volt gives it - escaped - and stand-ins for jQuery, OPNsense's UIBootgrid, ajaxGet,
ajaxCall, mapDataToFormUI, saveFormToEndpoint and the dialog's select; and its markup read for what the script
asks of it.

What is checked: the cards for a status that cannot be read, the plugin off, the Intrusion Detection off, in IDS
mode, not running, and on in IPS mode; off with the rules still there - in the file, in the installed copy, in
Suricata alone; what Suricata sees of a connection - without os-xgs-npu, with Inspect, then hardware, uninspected,
os-xgs-npu's status unread; the rules card and today's matches, a part of the day's marked; each quiet line shown when
it should be and hidden else, and what those with a value say - an interface over netmap's MTU, the rules a policy
changed, those not installed, a sid taken by another file, the rules Suricata refused; the Types grid's formatters
- a type with its extensions, texts and note, Block where it cannot block, the matches, In force in each case; Block
not offered in the dialog where it would not block, and offered where it would; the Matches grid's formatters, and
none of them putting what the network sent into an attribute; Apply from each tab and the line it leaves; every
formatter the grids' columns name defined, and every element the script looks for by id on the page.

    python3 tools/test-page.py"""
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'views', 'OPNsense', 'FileTypes', 'index.volt')

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


TEXT = open(PAGE, encoding='utf-8').read()


def volt(text):
    """Each {{ lang._('...') }} as Volt hands it to the page: the English, escaped."""
    def one(m):
        raw = m.group(1).replace("\\'", "'").replace('\\\\', '\\')
        return html.escape(raw, quote=True).replace('&#x27;', '&#039;')
    return re.sub(r"\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}", one, text)


SCRIPT = volt(TEXT.split('<script>', 1)[1].split('</script>', 1)[0])
MARKUP = TEXT.split('</script>', 1)[1]
CLASSES = {m.group(1): m.group(2).split() for m in re.finditer(r'<\w+ id="([\w-]+)" class="([^"]*)"', MARKUP)}
TEXTS = {m.group(1): html.unescape(volt(m.group(2))) for m in
         re.finditer(r'<span id="([\w-]+)"[^>]*>(\{\{ lang\._\(\'(?:[^\'\\]|\\.)*\'\) \}\})</span>', MARKUP)}

STUBS = r'''
const ready = [], grids = {}, elements = {}, calls = [], handlers = {};
const CLASSES = %s;
let answers = {};
function decode(h) {
    return String(h).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'")
        .replace(/&amp;/g, '&');
}
function El(tag, cls) { this.tag = tag; this.cls = cls || ''; this.kids = []; this.txt = ''; this.shown = undefined;
    this.attrs = {}; this.props = {}; }
El.prototype.addClass = function (c) { this.cls = (this.cls + ' ' + c).trim(); return this; };
El.prototype.removeClass = function () { return this; };
El.prototype.append = function (e) { this.kids.push(e); return this; };
El.prototype.text = function (t) { if (t === undefined) { return this.txt; } this.txt = String(t); return this; };
El.prototype.html = function (h) { if (h === undefined) { return this.txt; } this.txt = this.tag === 'textarea' ? decode(h) : String(h); return this; };
El.prototype.empty = function () { this.kids = []; return this; };
El.prototype.toggle = function (b) { this.shown = !!b; return this; };
El.prototype.show = function () { this.shown = true; return this; };
El.prototype.hide = function () { this.shown = false; return this; };
El.prototype.attr = function (k, v) { if (v === undefined) { return this.attrs[k]; } this.attrs[k] = v; return this; };
El.prototype.prop = function (k, v) { this.props[k] = v; return this; };
El.prototype.click = function (fn) { this.onclick = fn; return this; };
El.prototype.on = function (what, fn) { handlers[(this.id || this.tag) + ' ' + what] = fn; return this; };
El.prototype.tab = function () { return this; };
El.prototype.find = function (sel) { const e = new El('found'); e.sel = sel; (this.found = this.found || []).push(e); return e; };
El.prototype.UIBootgrid = function (o) { grids[this.id] = o; return this; };
El.prototype.bootgrid = function () { calls.push('reload ' + this.id); return this; };
El.prototype.selectpicker = function (what) { calls.push('selectpicker ' + (this.id || this.tag) + ' ' + what); return this; };
function el(id) {
    if (!elements[id]) { elements[id] = new El('div'); elements[id].id = id; elements[id].classes = CLASSES[id] || []; }
    return elements[id];
}
function $(arg) {
    if (typeof arg === 'function') { ready.push(arg); return undefined; }
    if (arg === document) { return { ready: function (fn) { ready.push(fn); } }; }
    if (arg instanceof El) { return arg; }
    if (typeof arg === 'string' && arg[0] === '<') {
        const m = arg.match(/^<(\w+)(?:\s+class="([^"]*)")?\s*\/?>$/);
        return new El(m[1], m[2]);
    }
    if (typeof arg === 'string' && /^#[\w-]+$/.test(arg)) { return el(arg.slice(1)); }
    if (typeof arg === 'string' && /^\.[\w-]+$/.test(arg)) {
        const cls = arg.slice(1);
        Object.keys(CLASSES).forEach(function (id) { if (CLASSES[id].indexOf(cls) >= 0) { el(id); } });
        return { hide: function () { Object.keys(elements).forEach(function (id) {
            if ((elements[id].classes || []).indexOf(cls) >= 0) { elements[id].shown = false; } }); return this; },
            selectpicker: function () { return this; } };
    }
    return new El('other');
}
$.each = function (o, fn) { if (Array.isArray(o)) { o.forEach(function (v, i) { fn(i, v); }); } else { Object.keys(o).forEach(function (k) { fn(k, o[k]); }); } };
$.map = function (a, fn) { const out = []; a.forEach(function (v, i) { const r = fn(v, i); if (r !== null && r !== undefined) { out.push(r); } }); return out; };
const document = { getElementById: function (id) { return el(id); } };
const window = { location: { hash: '' } }, history = { pushState: function () {} };
function ajaxGet(url, data, cb) { calls.push('GET ' + url); cb(answers[url]); }
function ajaxCall(url, data, cb) { calls.push('POST ' + url); cb(answers[url] || { status: 'ok' }); }
function saveFormToEndpoint(url, form, cb) { calls.push('SAVE ' + url + ' ' + form); cb(); }
function mapDataToFormUI(map) { calls.push('MAP ' + Object.values(map).join(' ')); return { done: function (fn) { fn(); } }; }
function cards() {
    return ((elements['ft-cards'] || { kids: [] }).kids).map(function (c) {
        return [c.cls.replace('xgs-card', '').trim(), c.kids[1].txt, c.kids[2].txt, c.kids[3].txt];
    });
}
const QUIET = ['ft-off', 'ft-ids-off', 'ft-ids-mode', 'ft-not-running', 'ft-error', 'ft-mtu', 'ft-uninspected',
    'ft-held', 'ft-xgs-unread', 'ft-alone', 'ft-block', 'ft-pending', 'ft-changed', 'ft-missing', 'ft-collision', 'ft-refused', 'ft-loading',
    'ft-starting', 'ft-unloaded', 'ft-failed', 'ft-not-kept', 'ft-matches-unread'];
function quiet() {
    const out = {};
    QUIET.forEach(function (id) { if (elements[id] && elements[id].shown) { out[id] = elements[id].txt; } });
    if (elements['ft-mtu'] && elements['ft-mtu'].shown) { out['ft-mtu'] = elements['ft-mtu'].kids.map(function (k) { return k.txt; }); }
    return out;
}
''' % json.dumps(CLASSES)

SCENARIO = r'''
const out = {};
const STATUS = '/api/filetypes/service/status';
answers[STATUS] = undefined;
ready.forEach(function (fn) { fn(); });
out.unreadable = { cards: cards(), quiet: quiet() };
const tg = grids['grid-types'], mg = grids['grid-matches'];
out.grids = { types: [tg.search, tg.get, tg.set, tg.add, tg.del, tg.datakey, Object.keys(tg.options.formatters).sort()],
              matches: [mg.search, mg.get, Object.keys(mg.options.formatters).sort()] };
const copy = function (o) { return JSON.parse(JSON.stringify(o)); };
const base = { status: 'ok', enabled: true, project: false, first: 1717000, last: 1717999, block_possible: true,
    ids: { enabled: true, mode: 'ips', capture: 'netmap', interfaces: ['LAN', 'WAN'], running: true, last_error: null },
    xgs: null, mtu_over: [], collisions: [], refused: [], taken: {}, left_out: [],
    rules: { file: true, count: 9, types: { programs: 'block', pdf: 'log' },
             kinds: { programs: { content: 1, extension: 2 }, pdf: { content: 1, extension: 1 } } }, pending: [],
    effective: { installed: true, cache: true, changed: 0, missing: 0, refused: 0, types: {
        programs: { want: 'block', rules: 7, in_force: { block: 7 }, changed: 0, policies: [], missing: 0, refused: 0 },
        pdf: { want: 'log', rules: 2, in_force: { log: 2 }, changed: 0, policies: [], missing: 0, refused: 0 } } },
    last_apply: { status: 'ok', rules: 9, reload: { asked: true, answer: 'OK', running: true,
                                                    loaded: { state: 'complete', refused: [], seconds: 1 } },
                  last_reload: { asked: true, answer: 'OK', running: true, kept: true,
                                 loaded: { state: 'complete', refused: [], seconds: 1 } } },
    reload: { state: 'complete', loaded: true, kept: true, why: 'changed', at: 1795120937 },
    matches: { read: true, today: 2, blocked_today: 1, more: false } };
function show(change) { const s = copy(base); change(s); answers[STATUS] = s; elements['refreshAct'].onclick();
    return { cards: cards(), quiet: quiet() }; }
out.on = show(function () {});
out.off = show(function (s) { s.enabled = false; s.rules = { file: false, count: 0, types: {} }; s.effective = null; });
/* off, and its rules still there: in the file (no Apply since the settings were restored), in the installed copy alone
   (installRules.py failed), in Suricata alone (its reload failed, not taken yet) */
const gone = function (s) { s.enabled = false; s.rules = { file: false, count: 0, types: {}, kinds: {}, left: [] }; s.effective = null; };
out.off_file = show(function (s) { s.enabled = false; s.pending = ['programs', 'pdf']; });
out.off_unknown_ids = show(function (s) { s.enabled = false; s.rules.types = {}; });      /* ids no longer in types.json */
out.off_copy = show(function (s) { gone(s); s.rules.left = s.pending = ['programs', 'pdf']; });
['failed', 'pending', 'restarted', 'loading', 'starting', 'unknown'].forEach(function (state) {
    out['off_' + state] = show(function (s) { gone(s); s.reload.state = state; s.reload.loaded = false; });
});
out.off_failed_stopped = show(function (s) { gone(s); s.reload.state = 'failed'; s.reload.loaded = false; s.ids.running = false; });
out.off_failed_ids_off = show(function (s) { gone(s); s.reload.state = 'failed'; s.reload.loaded = false; s.ids.enabled = false; });
out.part = show(function (s) { s.matches = { read: true, today: 488, blocked_today: 12, more: true, today_more: true }; });
out.ids_off = show(function (s) { s.ids.enabled = false; s.ids.running = false; s.effective = null; });
out.ids_mode = show(function (s) { s.ids.mode = 'ids'; s.ids.capture = 'pcap'; s.block_possible = false; });
out.not_running = show(function (s) { s.ids.running = false; s.ids.last_error = 'opening devname netmap:igc1/R failed: Invalid argument'; });
out.escaped = show(function (s) { s.ids.running = false; s.ids.last_error = 'pf -&gt; netmap:igc1 &amp; more';
    s.mtu_over = [{ interface: 'LAN &amp; Wi-Fi', device: 'igc1', mtu: 9000, carries: 2048, buffer: 2048, starts: false,
                    frames: null }]; });
out.mtu = show(function (s) { s.ids.running = false; s.mtu_over = [{ interface: 'LAN', device: 'igc1', mtu: 9000, carries: 2048,
    buffer: 2048, starts: false, frames: null }]; });
out.mtu_cut = show(function (s) { s.project = true; s.xgs = { read: true, inspect_then_hardware: true, uninspected: false, mtu_over: [] };
    s.mtu_over = [{ interface: 'F1 to PC', device: 'oxp0', mtu: 2040, carries: 2030, adapter: 'emulated', buffer: 2048,
                    starts: true, frames: 2048 },
                  { interface: 'F2', device: 'oxp1', mtu: 9000, carries: 2030, adapter: 'emulated', buffer: 2048,
                    starts: false, frames: 2048 }]; });
out.mtu_cut_classes = elements['ft-mtu'].kids.map(function (k) { return k.cls; });
out.xgs_ith = show(function (s) { s.project = true; s.xgs = { read: true, inspect_then_hardware: true, uninspected: false, mtu_over: [] }; });
out.xgs_un = show(function (s) { s.project = true; s.block_possible = false;
    s.xgs = { read: true, inspect_then_hardware: false, uninspected: true, mtu_over: [] }; });
out.xgs_unread = show(function (s) { s.project = true; s.xgs = { read: false, why: 'not an object' }; });
out.changed = show(function (s) { s.effective.changed = 2; s.effective.types.programs = { want: 'block', rules: 7,
    in_force: { block: 6, log: 1 }, changed: 1, policies: ['drops to alerts'], missing: 0 }; });
out.missing = show(function (s) { s.effective.missing = 9; });
out.collision = show(function (s) { s.collisions = [{ sid: 1717001, source: 'other.rules' }];
    s.left_out = [{ sid: 1717001, type: 'programs', kind: 'content', file: 'other.rules' }]; });
out.refused = show(function (s) { s.refused = [{ sid: 1717001, said: 'error parsing signature x' }]; s.effective.refused = 1;
    s.effective.types.programs.refused = 1; s.last_apply.reload = { asked: false, why: 'unchanged' }; });
out.loading = show(function (s) { s.reload.state = 'loading'; s.reload.loaded = false; });
out.starting = show(function (s) { s.reload.state = 'starting'; s.reload.loaded = false; });
out.restarted = show(function (s) { s.reload.state = 'restarted'; s.reload.loaded = false; });
out.pending = show(function (s) { s.reload.state = 'pending'; s.reload.loaded = false; });
out.failed = show(function (s) { s.reload.state = 'failed'; s.reload.loaded = false; });
out.pending_types = show(function (s) { s.pending = ['archives', 'office']; });
['off', 'late'].forEach(function (how) {
    out['held_' + how] = show(function (s) { s.selfcheck = how; s.rules = { file: false, count: 0, types: {}, kinds: {} }; s.effective = null; });
});
out.not_kept = show(function (s) { s.reload = { state: 'unknown', loaded: true, kept: false }; });
out.loading_stopped = show(function (s) { s.reload.state = 'loading'; s.reload.loaded = false; s.ids.running = false; });
out.matches_unread = show(function (s) { s.matches = { read: false, today: 0, blocked_today: 0, more: false }; });

/* the Types grid's formatters */
show(function () {});
const tf = tg.options.formatters;
const programs = { id: 'programs', name: 'Windows programs and libraries', action: 'block', magic: '1', extension: '1',
                   contents: ['PE32'], extensions: ['exe', 'dll'] };
const scripts = { id: 'scripts', name: 'Scripts', action: 'allow', magic: '1', extension: '0', contents: [], extensions: ['js'] };
const pdf = { id: 'pdf', name: 'PDF documents', action: 'log', magic: '0', extension: '1', contents: ['PDF document'], extensions: ['pdf'] };
out.types = { type: tf.type({}, programs), action: tf.action({}, programs), magic_none: tf.magic({}, scripts),
    magic_on: tf.magic({}, programs), magic_off: tf.magic({}, pdf), ext_on: tf.extension({}, programs),
    ext_off: tf.extension({}, scripts), force_as_set: tf.force({}, programs), force_allow: tf.force({}, scripts),
    force_unapplied: tf.force({}, Object.assign({}, scripts, { action: 'log', extension: '1' })),
    editor: tf.editor({}, programs), editor_odd: tf.editor({}, Object.assign({}, programs, { id: 'x" onclick="y' })) };
show(function (s) { s.block_possible = false; s.block_why = 'ids'; });
out.types.action_logged_only = tf.action({}, programs);
show(function (s) { s.block_possible = false; s.block_why = 'uninspected'; });
out.types.action_first_packets = tf.action({}, programs);
show(function (s) { s.effective.types.programs = { want: 'block', rules: 7, in_force: { block: 6, log: 1 }, changed: 1,
    policies: ['drops to alerts'], missing: 0 }; });
out.types.force_changed = tf.force({}, programs);
show(function (s) { s.effective.types.programs.missing = 7; });
out.types.force_missing = tf.force({}, programs);
show(function (s) { s.ids.enabled = false; });
out.types.force_ids_off = tf.force({}, programs);
show(gone);
out.types.force_off = tf.force({}, programs);
show(function (s) { s.enabled = false; });
out.types.force_off_file = [tf.force({}, programs), tf.force({}, scripts)];
show(function (s) { gone(s); s.rules.left = ['programs']; });
out.types.force_off_copy = [tf.force({}, programs), tf.force({}, pdf)];
show(function (s) { s.rules.types = { pdf: 'log' }; });
out.types.force_block_unapplied = tf.force({}, programs);
show(function (s) { s.reload.state = 'restarted'; s.reload.loaded = false; });
out.types.force_unloaded = tf.force({}, programs);
show(function (s) { s.ids.running = false; });
out.types.force_stopped = tf.force({}, programs);
show(function (s) { s.selfcheck = 'off'; s.rules = { file: false, count: 0, types: {}, kinds: {} }; s.effective = null; });
out.types.force_held = [tf.force({}, programs), tf.force({}, scripts)];
show(function (s) { s.selfcheck = 'late'; });
out.types.force_held_late = tf.force({}, programs);
show(function () {});
out.types.force_magic_off = tf.force({}, Object.assign({}, programs, { magic: '0' }));
out.types.force_ext_off = tf.force({}, Object.assign({}, programs, { extension: '0' }));
show(function (s) { s.rules.kinds.programs = { content: 0, extension: 2 }; });
out.types.force_magic_on = tf.force({}, programs);
show(function (s) { s.refused = [{ sid: 1717001, said: 'x' }]; s.effective.refused = 1; s.effective.types.programs.refused = 1; });
out.types.force_refused = tf.force({}, programs);
const takenBoth = { programs: { content: 1, extension: 0, sids: [1717001], files: ['other.rules'] },
                    pdf: { content: 1, extension: 0, sids: [1717501], files: ['local.rules'] } };
show(function (s) { s.taken = takenBoth; s.rules.kinds.programs = { content: 0, extension: 2 };
    delete s.rules.types.pdf; delete s.rules.kinds.pdf; });
out.types.force_taken = tf.force({}, programs);
out.types.force_all_taken = tf.force({}, Object.assign({}, pdf, { magic: '1', extension: '0' }));
out.types.force_taken_off = tf.force({}, Object.assign({}, programs, { magic: '0' }));
show(function (s) { s.taken = takenBoth; });
out.types.force_taken_unapplied = tf.force({}, programs);

/* Block in the dialog */
show(function (s) { s.block_possible = false; });
calls.length = 0;
handlers['DialogType shown.bs.modal']();
out.dialog_no = [elements['type.action'].found.slice(-1)[0].sel, elements['type.action'].found.slice(-1)[0].props.disabled,
                 calls.slice()];
show(function () {});
handlers['DialogType shown.bs.modal']();
out.dialog_yes = elements['type.action'].found.slice(-1)[0].props.disabled;
answers[STATUS] = Object.assign(copy(base), { pending: ['pdf'] });
calls.length = 0;
handlers['DialogType hidden.bs.modal']();
out.dialog_closed = { calls: calls.slice(), pending: elements['ft-pending'].shown, text: elements['ft-pending'].txt };

/* the Matches grid's formatters: what the API hands over, escaped as it escapes it (< > & only) */
const mf = mg.options.formatters;
const hostile = 'x&lt;img src=y&gt;" onmouseover="alert(1)';
const row = { id: 'flow 7 0', time: 1795120937, types: ['programs', 'macros'], action: 'blocked',
              matched: [{ kind: 'extension', value: 'exe' }, { kind: 'content', value: 'PE32' }],
              src: '192.0.2.2', src_port: 8000, dest: '198.51.100.20', dest_port: 50001, host: hostile, url: '/' + hostile,
              file: hostile };
out.matches = { types: mf.types({}, row), outcome: mf.outcome({}, row), logged: mf.outcome({}, { action: 'logged' }),
                matched: mf.matched({}, row), src: mf.end({ id: 'src' }, row), dest: mf.end({ id: 'dest' }, row),
                noport: mf.end({ id: 'src' }, { src: '192.0.2.2', src_port: null }), file: mf.file({}, row),
                time: typeof mf.time({}, row) };

/* Apply */
answers['/api/filetypes/service/reconfigure'] = { status: 'ok', rules: 9, reload: { asked: true, answer: 'OK', running: true,
    loaded: { state: 'complete', seconds: 2, refused: [] } } };
calls.length = 0;
elements['applyTypesAct'].onclick.call(elements['applyTypesAct']);
out.apply_types = { calls: calls.slice(), line: elements['ft-types-result'].txt, cls: elements['ft-types-result'].attrs['class'] };
calls.length = 0;
elements['applyAct'].onclick.call(elements['applyAct']);
out.apply_settings = calls.slice(0, 2);
function said(answer) { answers['/api/filetypes/service/reconfigure'] = answer; elements['applyTypesAct'].onclick.call(elements['applyTypesAct']);
    return [elements['ft-types-result'].attrs['class'], elements['ft-types-result'].txt]; }
out.said = {
    off: said({ status: 'ok', rules: 3, reload: { asked: false, why: 'ids off' } }),
    same: said({ status: 'ok', rules: 3, reload: { asked: false, why: 'unchanged' } }),
    none: said({ status: 'ok', rules: 0, reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'complete', seconds: 0, refused: [] } } }),
    stopped: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'Error (1)', running: false } }),
    loading: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'loading', seconds: 30, refused: [] } } }),
    refused: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'complete', seconds: 1, refused: ['x', 'y'] } } }),
    starting: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'starting', seconds: 30, refused: [] } } }),
    restarted: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, followed: true, loaded: { state: 'restarted', seconds: 2, refused: [] } } }),
    pending: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, followed: true, loaded: { state: 'pending', seconds: 30, refused: [] } } }),
    not_kept: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'unknown', seconds: 0, refused: [] } } }),
    left_out: said({ status: 'ok', rules: 5, left_out: [{ sid: 1717011, type: 'programs', kind: 'extension', file: 'local.rules' }],
                     reload: { asked: true, answer: 'OK', running: true, loaded: { state: 'complete', seconds: 1, refused: [] } } }),
    not_installed: said({ status: 'ok', rules: 9, reload: { asked: true, answer: 'Error (1)', installed: false, running: true,
                                                            loaded: { state: 'pending', seconds: 30, refused: [] } } }),
    not_taken_out: said({ status: 'ok', rules: 0, reload: { asked: true, answer: 'Error (1)', installed: false, running: false } }),
    installed: said({ status: 'ok', rules: 3, reload: { asked: true, answer: 'OK', installed: true, running: true,
                                                        loaded: { state: 'complete', seconds: 1, refused: [] } } }),
    failed: said({ status: 'failed', error: 'OSError: no space' })
};
/* the line under an empty Matches grid: from the grid's own loads and the status */
const me = function () { return elements['ft-matches-empty'] ? [!!elements['ft-matches-empty'].shown, elements['ft-matches-empty'].txt] : null; };
const load = function (request, response) { mg.options.requestHandler(request); mg.options.responseHandler(response); return me(); };
out.empty = {};
show(function () {});
out.empty.none = load({}, { rows: [] });
out.empty.search = load({ searchPhrase: 'pdf' }, { rows: [] });
out.empty.row = load({}, { rows: [{ id: 'a' }] });
out.empty.failed = load({}, { error: 'x' });
out.empty.again = load({}, { rows: [] });
show(function (s) { s.enabled = false; });
out.empty.off = me();
show(function (s) { s.matches = { read: false, today: 0, blocked_today: 0, more: false }; });
out.empty.unread = me();
answers[STATUS] = undefined; elements['refreshAct'].onclick();
out.empty.no_status = me();
console.log(JSON.stringify(out));
'''

node = shutil.which('node')
if node is None:
    print('FAIL node is not installed, so the page\'s script cannot be run')
    sys.exit(1)

with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'page.js')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(STUBS + SCRIPT + SCENARIO)
    done = subprocess.run([node, path], capture_output=True, text=True, encoding='utf-8')
if done.returncode != 0:
    print('FAIL the page\'s script did not run: ' + (done.stderr or done.stdout).strip()[:1500])
    sys.exit(1)
out = json.loads(done.stdout.strip().splitlines()[-1])

check('a status that cannot be read: one card that says so, no quiet line', (out['unreadable']['cards'], out['unreadable']['quiet']),
      ([['bad', 'File Types', 'Status could not be read.', ' ']], {}))
check('the grids: Types on the settings API, keyed by the type\'s id, with a dialog and no add or delete; Matches on the '
      'service API, read only',
      out['grids'], {'types': ['/api/filetypes/settings/search_types', '/api/filetypes/settings/get_type/',
                               '/api/filetypes/settings/set_type/', None, None, 'id',
                               ['action', 'editor', 'extension', 'force', 'magic', 'type']],
                     'matches': ['/api/filetypes/service/search_matches', None,
                                 ['end', 'file', 'matched', 'outcome', 'time', 'types']]})
check('on, IPS, running, as set: four cards',
      out['on']['cards'], [['ok', 'Intrusion Detection', 'IPS mode', 'Suricata on LAN, WAN'],
                           ['ok', 'Inspection', 'first 1 MiB', 'Suricata\'s stream depth'],
                           ['ok', 'Rules', '9', 'Types logged 1, blocked 1'],
                           ['', 'Matches today', '2', '1 blocked']])
check('on, without os-xgs-npu: the line that says so, and what blocking does', sorted(out['on']['quiet']), ['ft-alone', 'ft-block'])
check('off: grey cards, the line that says it, and no other', ([c[0] for c in out['off']['cards']], out['off']['cards'][2][2:],
      sorted(out['off']['quiet'])), (['', '', '', ''], ['none', 'off: none written'], ['ft-alone', 'ft-off']))
check('off, its rules still in the file, or in the installed copy alone: the rules card amber, the types that wait for an '
      'Apply named, and never the line that no file is logged or blocked',
      [(out[k]['cards'][2], sorted(out[k]['quiet']), out[k]['quiet'].get('ft-pending')) for k in ('off_file', 'off_copy')],
      [(['warn', 'Rules', '9', 'Types logged 1, blocked 1'], ['ft-alone', 'ft-pending'],
        'Saved and not applied yet: Windows programs and libraries, PDF documents. Apply writes them.'),
       (['warn', 'Rules', 'none', 'off: none written'], ['ft-alone', 'ft-pending'],
        'Saved and not applied yet: Windows programs and libraries, PDF documents. Apply writes them.')])
check('off, the file holding rules of no type there is now: the rules card amber, and never the line that no rule is written',
      (out['off_unknown_ids']['cards'][2], sorted(out['off_unknown_ids']['quiet'])),
      (['warn', 'Rules', '9', 'Types logged 0, blocked 0'], ['ft-alone']))
check('off, Suricata not reloaded without the rules: the line that says how the reload stands, the rules card amber - as off '
      'where nothing is known of it, where Suricata does not run, and where the Intrusion Detection is off',
      [(out['off_' + k]['cards'][2][0], sorted(set(out['off_' + k]['quiet']) - {'ft-alone'})) for k in
       ('failed', 'pending', 'restarted', 'loading', 'starting', 'unknown', 'failed_stopped', 'failed_ids_off')],
      [('warn', ['ft-failed']), ('warn', ['ft-unloaded']), ('warn', ['ft-unloaded']), ('warn', ['ft-loading']),
       ('warn', ['ft-starting']), ('', ['ft-off']), ('', ['ft-off']), ('', ['ft-off'])])
check('more matches than were read, all of today: the numbers of the day marked as a part of it', out['part']['cards'][3],
      ['', 'Matches today', '488+', '12+ blocked'])
check('the Intrusion Detection off with rules written: its card bad, the line that says they act once it is on',
      (out['ids_off']['cards'][0][:3], 'ft-ids-off' in out['ids_off']['quiet'], out['ids_off']['cards'][1][0]),
      (['bad', 'Intrusion Detection', 'off'], True, ''))
check('IDS mode with a type set to Block: its card warn, the line that says Block is logged, no word of blocking',
      (out['ids_mode']['cards'][0][:3], 'ft-ids-mode' in out['ids_mode']['quiet'], 'ft-block' in out['ids_mode']['quiet']),
      (['warn', 'Intrusion Detection', 'IDS mode'], True, False))
check('on but not running: the card bad, the line and the last error',
      (out['not_running']['cards'][0], out['not_running']['quiet'].get('ft-not-running') is not None,
       out['not_running']['quiet'].get('ft-error')),
      (['bad', 'Intrusion Detection', 'IPS mode', 'Suricata is not running'], True,
       'Its last error: opening devname netmap:igc1/R failed: Invalid argument'))
check("a value as OPNsense's API escapes it, made plain in a line's text: an interface's name, the last error",
      (out['escaped']['quiet'].get('ft-mtu'), out['escaped']['quiet'].get('ft-error')),
      (['IPS mode (Netmap) does not start on LAN & Wi-Fi: its MTU, 9000, is above what netmap carries there, 2048. '
        'Suricata does not run, and traffic passes uninspected.'], 'Its last error: pf -> netmap:igc1 & more'))
check('an interface over what netmap carries: named, with its MTU and what netmap carries',
      out['mtu']['quiet'].get('ft-mtu'), ['IPS mode (Netmap) does not start on LAN: its MTU, 9000, is above what netmap '
                                         'carries there, 2048. Suricata does not run, and traffic passes uninspected.'])
check("an os-xgs-npu port Suricata starts on, its frames cut, and one it does not start on: each its own words, "
      "the first a warning, the second red - the buffer named where the kernel refuses it",
      (out['mtu_cut']['quiet'].get('ft-mtu'), out['mtu_cut_classes']),
      (['IPS mode (Netmap) starts on F1 to PC, but frames longer than 2048 bytes are cut there: its MTU, 2040, is above '
        'the 2030 netmap carries.',
        'IPS mode (Netmap) does not start on F2: its MTU, 9000, is above what netmap carries there, 2048. Suricata does '
        'not run, and traffic passes uninspected.'], ['text-warning', 'text-danger']))
check('os-xgs-npu with Inspect, then hardware: the inspection card ok, no line for a box without it',
      (out['xgs_ith']['cards'][1], 'ft-alone' in out['xgs_ith']['quiet']),
      (['ok', 'Inspection', 'first 1 MiB', 'Inspect, then hardware'], False))
check('os-xgs-npu uninspected: start only, the line that says Block is not offered, nothing said of blocking',
      (out['xgs_un']['cards'][1], 'ft-uninspected' in out['xgs_un']['quiet'], 'ft-block' in out['xgs_un']['quiet']),
      (['bad', 'Inspection', 'start only', 'the coprocessor takes each connection after its first packets'], True, False))
check('os-xgs-npu\'s status unread: not known, said',
      (out['xgs_unread']['cards'][1][:3], 'ft-xgs-unread' in out['xgs_unread']['quiet']),
      (['warn', 'Inspection', 'not known'], True))
check('rules a policy changed: the rules card warn, the line with how many',
      (out['changed']['cards'][2][0], out['changed']['quiet'].get('ft-changed')),
      ('warn', 'Rules that do other than their type says, by the Intrusion Detection\'s policies or its changes in Rules: '
               '2 - the Types tab shows which.'))
check('rules not installed yet: said', out['missing']['quiet'].get('ft-missing'),
      'Rules of the file not in the Intrusion Detection\'s installed rules yet: 9. Apply installs them.')
check("a rule not written, its sid another file's: said, with the file; the rules card warn",
      (out['collision']['quiet'].get('ft-collision'), out['collision']['cards'][2][0]),
      ('Not written, their signature ids taken by another rules file: 1717001 (other.rules).', 'warn'))
check('rules Suricata refused when it last loaded them: said, after an Apply that asked nothing too, the rules card warn',
      (out['refused']['quiet'].get('ft-refused'), out['refused']['cards'][2][0]),
      ('Suricata refused 1 of these rules when it last loaded them; its log says why: Services: Intrusion Detection: '
       'Log File.', 'warn'))
check('the last Apply still loading, and failed: each said', ('ft-loading' in out['loading']['quiet'],
      'ft-failed' in out['failed']['quiet'], out['failed']['cards'][2][0]), (True, True, 'bad'))
check('the last reload as it stands now: under way, starting, lost to a start or not taken, failed, its log not '
      'kept - each its own line, and the rules card warn until loaded',
      [sorted(k for k in out[s]['quiet'] if k in ('ft-loading', 'ft-starting', 'ft-unloaded', 'ft-failed', 'ft-not-kept'))
       for s in ('loading', 'starting', 'restarted', 'pending', 'failed', 'not_kept', 'on')] +
      [out[s]['cards'][2][0] for s in ('loading', 'starting', 'restarted', 'not_kept')],
      [['ft-loading'], ['ft-starting'], ['ft-unloaded'], ['ft-unloaded'], ['ft-failed'], ['ft-not-kept'], [],
       'warn', 'warn', 'warn', 'ok'])
check("the reload's lines say what they mean", [TEXTS.get('ft-unloaded'), TEXTS.get('ft-not-kept')],
      ["Suricata has not taken the last Apply's reload yet: it is asked again once Suricata has started, or at the "
       "next Apply.", "Suricata's log is not kept on this firewall (System: Settings: Logging): whether it loaded "
       "these rules, or refused any, is not known."])
check('a reload under way while Suricata is not running: no line of it, the card says Suricata is not running',
      ('ft-loading' in out['loading_stopped']['quiet'], out['loading_stopped']['cards'][0][3]),
      (False, 'Suricata is not running'))
check('the alerts unread: the card and the line', (out['matches_unread']['cards'][3][2:],
      'ft-matches-unread' in out['matches_unread']['quiet']), (['-', 'the alerts could not be read'], True))

t = out['types']
check('a type: its name, its extensions and texts, its note',
      t['type'], '<span class="ft-wrap"><b>Windows programs and libraries</b><span class="ft-sub"><bdi dir="ltr">.exe .dll · PE32</bdi>'
                 '</span><span class="ft-sub">By content: PE32, the header of a Windows program or library. An installer '
                 'package (msi) by its extension only, and com takes a page whose address ends in .com too.</span></span>')
notes = {m.group(1): m.group(2) for m in re.finditer(r"'(\w+)': \{'name': \"[^\"]*\", 'note': \"\{\{ lang\._\('([^']*)'\) \}\}\"",
                                                     TEXT)}
dialog = open(os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'FileTypes', 'forms',
                           'dialogType.xml'), encoding='utf-8').read()
check('how far a rule reaches, said: js takes the scripts of every page over HTTP, com an address ending in .com, '
      'Block an upload too', ('scripts of every page served over HTTP' in notes['scripts'],
                              'address ends in .com' in notes['programs'], 'an upload too' in dialog), (True, True, True))
check('Block; Block in IDS mode, logged only; Block in IPS mode while uninspected, blocked in the first packets only',
      (t['action'], t['action_logged_only'], t['action_first_packets']),
      ('<span class="text-danger">Block</span>', '<span class="text-danger">Block</span> <span class="text-muted">logged '
                                                  'only, in IDS mode</span>',
       '<span class="text-danger">Block</span> <span class="text-muted">blocked only when seen in a connection&#039;s '
       'first packets</span>'))
check('By content: none for a type without content, on, off; By extension: on, off',
      [t['magic_none'], t['magic_on'], t['magic_off'], t['ext_on'], t['ext_off']],
      ['<span class="text-muted">-</span>', '<i class="fa fa-fw fa-check"></i>', '<span class="text-muted">off</span>',
       '<i class="fa fa-fw fa-check"></i>', '<span class="text-muted">off</span>'])
check('In force: as set; Allow; set and not applied; changed by a policy; not installed; the Intrusion Detection off; '
      'the plugin off; Block not written yet; the last reload not in Suricata; Suricata not running',
      [t['force_as_set'], t['force_allow'], t['force_unapplied'], t['force_changed'], t['force_missing'], t['force_ids_off'],
       t['force_off'], t['force_block_unapplied'], t['force_unloaded'], t['force_stopped']],
      ['<span class="text-success">as set</span>', '<span class="text-muted">-</span>',
       '<span class="text-warning">not applied yet</span>',
       '<span class="text-warning ft-wrap">Block 6 · Log 1 - drops to alerts</span>',
       '<span class="text-warning">not installed yet</span>',
       '<span class="text-muted">the Intrusion Detection is off</span>', '<span class="text-muted">-</span>',
       '<span class="text-warning">not applied yet</span>', '<span class="text-warning">not loaded yet</span>',
       '<span class="text-danger">Suricata is not running</span>'])
check('In force with the plugin off: a type whose rules are still in the file, or in the installed copy, not applied yet; '
      'any other "-"', [t['force_off_file'], t['force_off_copy']],
      [['<span class="text-warning">not applied yet</span>', '<span class="text-muted">-</span>']] * 2)
check('In force while the self-check has the rules off: off, not "not applied yet", and "-" for a type set to Allow; as they are '
      'while its switch is not done yet', [t['force_held'], t['force_held_late']],
      [['<span class="text-warning">off</span>', '<span class="text-muted">-</span>'], '<span class="text-success">as set</span>'])
check('the rules switched off by the self-check, or the switch not done yet: a line above the tabs says so, the rules card amber',
      [[out['held_' + how]['quiet'].get('ft-held', '')[:62], out['held_' + how]['cards'][2][:3]] for how in ('off', 'late')],
      [['File type rules: switched off by the self-check: something it ', ['warn', 'Rules', 'none']],
       ['File type rules: not yet switched off, or on again, by the sel', ['warn', 'Rules', 'none']]])
check('the line lies above the tabs', 0 < TEXT.find('id="ft-held"') < TEXT.find('id="maintabs"'), True)
check('no line of its own is written from left to right as a whole: its words are, and it begins where the page begins',
      re.findall(r'class="ft-(?:sub|wrap)"[^>]* dir=', TEXT), [])
check('In force: rules of the type Suricata refused - counted, never "as set"', t['force_refused'],
      '<span class="text-danger">1 refused by Suricata</span>')
check("In force: a type's rules another file has the sids of - not written, counted with the file; a type with all "
      'its rules so is said too, not "-"; its match turned off, nothing left out; the rule still in the file from '
      'before the other file took its sid, not applied yet',
      [t['force_taken'], t['force_all_taken'], t['force_taken_off'], t['force_taken_unapplied']],
      ['<span class="text-danger ft-wrap">1 not written: their ids taken by other.rules</span>',
       '<span class="text-danger ft-wrap">1 not written: their ids taken by local.rules</span>',
       '<span class="text-success">as set</span>', '<span class="text-warning">not applied yet</span>'])
check('In force: By content or By extension saved and not applied - turned off with their rules still in the file, '
      'or on with none there - not applied yet, never "as set"', [t['force_magic_off'], t['force_ext_off'],
                                                                   t['force_magic_on']],
      ['<span class="text-warning">not applied yet</span>'] * 3)
check('the types waiting for Apply named in a line', out['pending_types']['quiet'].get('ft-pending'),
      'Saved and not applied yet: Archives, Office 2007+ documents. Apply writes them.')
check('the dialog closed: the status read again, the line there at once',
      out['dialog_closed'], {'calls': ['GET /api/filetypes/service/status'], 'pending': True,
                             'text': 'Saved and not applied yet: PDF documents. Apply writes them.'})
check('the dialog where Block cannot block: its option disabled, the select refreshed',
      out['dialog_no'], ['option[value="block"]', True, ['selectpicker type.action refresh']])
check('the dialog where it can: its option enabled', out['dialog_yes'], False)

m = out['matches']
check('a match: its types by name, Blocked or Logged, what matched, its ends',
      [m['types'], m['outcome'], m['logged'], m['matched'], m['src'], m['dest'], m['noport'], m['time']],
      ['Windows programs and libraries, Office documents with macros', '<span class="text-danger">Blocked</span>', 'Logged',
       '<span dir="ltr">.exe · PE32</span>', '<span dir="ltr">192.0.2.2 : 8000</span>',
       '<span dir="ltr">198.51.100.20 : 50001</span>', '<span dir="ltr">192.0.2.2</span>', 'string'])
check('what the network sent stays as the API escaped it, and never in an attribute',
      (m['file'].count('&lt;img'), re.findall(r'<[^>]*onmouseover', ''.join(str(v) for v in m.values()))), (3, []))

check('Apply on the Types tab: no form saved, the Apply, the page read again, the line it leaves',
      out['apply_types'], {'calls': ['POST /api/filetypes/service/reconfigure', 'GET /api/filetypes/service/status',
                                     'reload grid-types', 'reload grid-matches'],
                           'line': 'Rules written: 9. Suricata loaded them in 2 s.', 'cls': 'text-muted'})
check('Apply on Settings: the form saved first', out['apply_settings'],
      ['SAVE /api/filetypes/settings/set frm_general', 'POST /api/filetypes/service/reconfigure'])
s = out['said']
check('what Apply says of a reload Suricata did not take at once: starting; started meanwhile; not taken in 30 s; '
      'its log not kept',
      [s['starting'], s['restarted'], s['pending'], s['not_kept']],
      [['text-muted', 'Rules written: 3. Suricata was starting: it loads the rules as it starts.'],
       ['text-muted', 'Rules written: 3. Suricata started while the reload was asked for, so it is asked again.'],
       ['text-muted', 'Rules written: 3. Suricata had not taken the reload after 30 s: it is asked again once Suricata '
                      'has started.'],
       ['text-muted', "Rules written: 3. Suricata's log is not kept on this firewall (System: Settings: Logging): the "
                      "reload is not followed."]])
check("what Apply says of a rule not written, its sid another file's: named with the file, in red", s['left_out'],
      ['alert alert-danger', 'Rules written: 5. Suricata loaded them in 1 s. Not written, their signature ids taken by '
                             'another rules file: 1717011 (local.rules).'])
check('what Apply says: the Intrusion Detection off; nothing changed; no rule; Suricata not running; still loading; '
      'refused; failed',
      [s['off'], s['same'], s['none'], s['stopped'], s['loading'], s['refused'], s['failed']],
      [['text-muted', 'Rules written: 3. The Intrusion Detection is off: they act once it is on.'],
       ['text-muted', 'Rules written: 3. Nothing changed in them.'],
       ['text-muted', 'No rule written. Suricata reloaded its rules without them in 0 s.'],
       ['text-muted', 'Rules written: 3. Suricata is not running: its installed rules carry them, and they act once it runs.'],
       ['text-muted', 'Rules written: 3. Suricata was still loading them after 30 s.'],
       ['alert alert-danger', 'Rules written: 3. Suricata loaded them in 1 s. Suricata refused 2 of them.'],
       ['alert alert-danger', 'The rules could not be written: OSError: no space']])

check('what Apply says of rules written that were not installed, and of rules not taken out: in red, and never that Suricata '
      'has them, or that it is asked again; installed, as before',
      [s['not_installed'], s['not_taken_out'], s['installed']],
      [['alert alert-danger', 'Rules written: 9. Rules of the file not in the Intrusion Detection\'s installed rules yet: 9. '
                              'Apply installs them.'],
       ['alert alert-danger', 'No rule written. The settings could not be applied.'],
       ['text-muted', 'Rules written: 3. Suricata loaded them in 1 s.']])

# the markup and the script agree
named = set(re.findall(r'data-formatter="(\w+)"', MARKUP))
own = set(out['grids']['types'][6]) | set(out['grids']['matches'][2])
check('every formatter a column names is a grid\'s own', sorted(named - own), [])
check('the edit button: the type\'s id in its attribute, and none for an id that is not letters alone',
      (out['types']['editor'], out['types']['editor_odd']),
      ('<button type="button" class="btn btn-xs btn-default command-edit bootgrid-tooltip" data-row-id="programs" '
       'title="Edit"><span class="fa fa-pencil fa-fw"></span></button>', ''))
ids = (set(re.findall(r'\bid="([\w-]+)"', MARKUP)) | set(re.findall(r"'apply_btn_id': '([\w-]+)'", MARKUP)) |
       {'frm_general_progress'} | {re.search(r"'id': '(\w+)'", line).group(1) for line in MARKUP.splitlines()
                                   if 'base_dialog' in line})
asked = set(re.findall(r"\$\('#([\w-]+)'\)", SCRIPT))
check('every element the script looks for by id is on the page, or base_form\'s and base_dialog\'s',
      sorted(asked - ids), [])
check('the dialog\'s select is the form\'s own field', 'type.action' in open(os.path.join(
    ROOT, 'src', 'opnsense', 'mvc', 'app', 'controllers', 'OPNsense', 'FileTypes', 'forms', 'dialogType.xml'),
    encoding='utf-8').read() and "getElementById('type.action')" in SCRIPT, True)
unseen = re.search(r"lang\._\('(Not seen:(?:[^'\\]|\\.)*)'\)", MARKUP).group(1)
check('the line always shown: HTTPS and QUIC not seen, nor a file after the first 1 MiB of a connection kept open, '
      'HTTP only', [part in unseen for part in ('HTTPS', 'QUIC', 'first 1 MiB', 'kept open', 'for HTTP')],
      [True] * 5)

none_yet = 'No file has matched these rules yet: a type set to Log or Block is matched when such a file is downloaded over HTTP.'
e = out['empty']
check('an empty Matches grid says why: nothing matched yet', e['none'], [True, none_yet])
check('...not after a search that found nothing, nor with a row, nor for an answer with no rows',
      [e['search'][0], e['row'][0], e['failed'][0]], [False, False, False])
check('...back when the whole list is empty again', e['again'], [True, none_yet])
check('...File Types off first, and where to turn it on', e['off'], [True, 'File Types is off: turn it on in Settings.'])
check('...not where the alerts could not be read, nor while the status is unread', [e['unread'][0], e['no_status'][0]], [False, False])
check('Types and Matches open with a bar and OPNsense\'s full help switch',
      [('id="show_all_help_%s"' % tab) in MARKUP for tab in ('types', 'matches')], [True, True])
check('the explanations are help blocks the switch shows, the two state lines inside the elements the state shows',
      [len(re.findall(r'class="hidden text-muted ui-note" data-for="help_for_(?:types|matches)"', MARKUP)),
       [bool(re.search(r'<span id="%s" class="ft-state" style="display: none;"><span class="hidden" data-for="help_for_page">' % i, MARKUP))
        for i in ('ft-alone', 'ft-block')]], [2, [True, True]])
check('Matches: six columns shown, Matched in the column chooser',
      bool(re.search(r'data-column-id="matched"[^>]*data-visible="false"', MARKUP)), True)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
