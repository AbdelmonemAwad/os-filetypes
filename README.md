<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/readme/banner-light.svg">
  <img src="docs/images/readme/banner-light.svg" alt="os-filetypes - Files allowed, logged or blocked by their type" width="100%">
</picture>

<p align="center">
  <img alt="status: written, not released" src="https://img.shields.io/badge/status-written%2C%20not%20released-lightgrey.svg?style=flat-square">
  <a href="https://github.com/AbdelmonemAwad/os-filetypes/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-filetypes/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# File Types for OPNsense

A policy page for file types - allowed, logged or blocked by type - that writes Suricata rules for OPNsense's intrusion detection.

> ~~**Planned - nothing here runs yet.** This repository was opened on 2026-11-16 to hold
> File Types as a plugin of its own. No code has been written or moved into it, and there is no
> release.~~
>
> **Written, not released (2026-11-20).** The first part is here: seven file types, an action for each,
> the Suricata rules written from them, what is in force, and what the rules matched. This code has not
> run on an appliance yet: what was run is under [What is tested](#what-is-tested).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#the-types">The types</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Services: Intrusion Detection: File Types** (XGS: File Types, order 65, when os-xgs-npu is installed), one
page:

- **a policy per type** - for each of [seven types](#the-types), Allow, Log or Block, and whether a file is
  matched by its content, by its extension, or both. Off by default, every type Allow until set;
- **the rules** - at Apply, `make_rules.py` writes, for each type set to Log, an `alert` rule for each text
  libmagic names the type by (`filemagic`) and for each of its extensions (`fileext`), and for each type set
  to Block a `drop` rule of each, into `/usr/local/etc/suricata/rules/os-filetypes.rules` - OPNsense's own
  rule directory, so the Intrusion Detection installs the file with its own rulesets, lists its rules under
  Rules, and applies its policies and its changes to a rule to them as to any other. Allow writes no rule;
  off, or every type Allow, there is no file. Each rule keeps its signature id for good, from the block
  1,717,000 to 1,717,999 inside the range [sidallocation.org](https://sidallocation.org/) - the registry
  Suricata's documentation names - keeps for local rules. A rule whose signature id another rules file of
  the directory has is not written, and is named: the plugin never displaces another file's rule;
- **the reload** - where the file changed, `configctl ids reload`: OPNsense's `installRules.py`, then
  Suricata's rules swapped live by its signal, without a restart. configctl returns once the signal is sent,
  so the Apply reads Suricata's log - its day files as OPNsense keeps them, never the `latest.log` link,
  which is moved once an hour - a second at a time, 30 s at most, for its `rule reload complete`, and for
  any rule of the file it refused, and says which - or that Suricata was still loading, or not running.
  The reload asked is kept, and read in the log again later: an Apply that changes nothing reloads nothing,
  nor one while a reload is under way, nor one after a reload that ended late; one after a reload that
  failed, or was never taken, asks again. A reload asked while Suricata starts is lost - Suricata ignores
  its signal until it has started - so it is asked again once Suricata has started, by a follower configd
  runs in its background. Where OPNsense keeps no log (local logging off), the reload is not followed.
  With the Intrusion Detection off nothing is reloaded: its own Apply installs the file when it is turned
  on;
- **what is in force** - for each type, what its installed rules do, from the copy the Intrusion Detection
  installed after its policies and the owner's changes in Rules, with the policy that made a rule differ
  from its rule cache; "not applied yet" for a change saved and not applied - the action, By content or By
  extension; "not loaded yet" until Suricata has the last reload's rules; the rules Suricata refused when it
  last loaded them, a reload or a start, until a load without them; and the rules not written, their
  signature ids another file's;
- **the matches** - the Intrusion Detection's alerts of these rules, read as its Alerts page reads them
  (`configctl ids query alerts`, filtered to the plugin's ids), the newest 500, one row a file: a file
  matched by its content and by its extension is one row, a blocked one Blocked; a file whose request
  Suricata did not see - in a connection already open when it started - has no URL and no name there, not
  libhtp's placeholder for them (`/libhtp::request_uri_not_seen`);
- **what the box does with it** - the cards say whether the Intrusion Detection is on, in IDS or IPS mode,
  and whether Suricata runs, with its last error since it last started where it should run and does not;
  where os-xgs-npu is installed, its own answer whether Suricata sees each connection past its first
  packets, and its front ports inspected through netmap at an MTU their netmap adapter cannot carry - above
  netmap's buffer Suricata does not start there, below it Suricata starts and longer frames are cut; every
  other interface given to IPS through netmap, a lagg among them, and every one without os-xgs-npu, checked
  against netmap's buffer by the plugin itself. Block is offered in IPS mode only, and not while os-xgs-npu
  says the coprocessor takes each connection after its first packets; a type already set to Block is said to
  be logged only in IDS mode, and blocked only when seen in a connection's first packets there.

## The types

The seven of phase 0, each with the texts libmagic names it by - those `file` 5.46 printed on the second XGS
3300 for the lab's samples, the others libmagic's own words in its source - and its extensions, in
`src/opnsense/scripts/filetypes/types.json`:

| type | by content (`filemagic`) | by extension (`fileext`) |
|---|---|---|
| Windows programs and libraries | PE32 | exe, dll, scr, com, cpl, msi |
| Scripts | - (libmagic names a script as text) | js, jse, vbs, vbe, ps1, bat, cmd, hta, wsf, lnk |
| Archives | RAR archive data, 7-zip archive data, gzip compressed data, Microsoft Cabinet archive data - a zip by its extension only (below) | zip, rar, 7z, gz, cab, iso |
| Office 2007+ documents | Microsoft Word 2007+, Microsoft Excel 2007+, Microsoft PowerPoint 2007+, Microsoft OOXML | docx, xlsx, pptx |
| Office documents with macros | - (libmagic names one as its plain form) | docm, dotm, xlsm, xltm, xlam, pptm, potm, ppsm, ppam |
| PDF documents | PDF document | pdf |
| Android packages | Android package | apk |

An Office document with macros is named by libmagic exactly as its plain form (measured, below), so Office
2007+ documents by content takes those too, and Office documents with macros catches only what carries its
own extension - which the sender chooses.

A zip has no text: in the part of a file Suricata holds, libmagic names a zip as data (measured on the second
XGS 3300 for zips of 632 to 20,122 bytes, whatever `file` prints for the whole file), and the text Zip archive
matched only a 7-zip file, whose name holds it - `filemagic` looks for its text anywhere in the name, in any case.

How far a rule reaches: to Suricata every HTTP body is a file - a response named by its Content-Disposition, else
by the last part of its address, and a request body too, so a file uploaded (a PUT, a form's POST) is matched as a
download is - and an extension matches the end of that name. So:

- **js** (Scripts) takes the scripts of every page served over plain HTTP, the firewall's own GUI where it is
  served so among them: set to Block, those pages break; set to Log, they fill the Matches tab;
- **com** (Windows programs and libraries) takes any address that ends in .com, such as `/go/www.example.com`;
- **an upload** of a type set to Block is dropped as a download is.

## What it does not do

- **a file in HTTPS or QUIC** - both carry it encrypted, and Suricata does not see it.
- **a file that starts after the first 1 MiB of a connection kept open** - past `stream.reassembly.depth`
  Suricata inspects no more of a stream, on a plain OPNsense too (measured below: none of thirteen files
  behind a 2 MiB one in one HTTP/1.1 connection).
- **any protocol but HTTP** - the rules are written for HTTP, the form the lab measured. Suricata finds
  files in SMTP, FTP, SMB and NFS too; their rules are not written yet. HTTP/2 in cleartext is HTTP to
  Suricata 8 - a rule's `http` covers HTTP/1 and HTTP/2 - so these rules reach it too; not measured yet, and
  rare, as browsers send HTTP/2 inside TLS.
- **tell the client** - a blocked download stops before its file arrives and hangs until the client gives
  up; no reset is sent (measured below).
- **block in IDS mode** - IDS mode listens; a type set to Block is logged there, and the page says so.
- **see past the first packets of a connection on an XGS appliance without Inspect, then hardware** -
  there the coprocessor takes a connection after its start, and a type set to Block is dropped only when
  Suricata sees its file in those first packets; os-xgs-npu's *Inspect, then hardware*, in IPS mode through
  Netmap, puts the start of each connection through Suricata first.
- **judge a file whole** - libmagic names a type from the file's first bytes as Suricata holds them, at
  least 512; a file shorter than that is matched by its extension alone (measured below: a 168-byte zip).

## Not yet, and why

- **the plugin on an appliance and the page in a browser** - everything of this code ran away from an
  appliance; the lab is to run it on the second XGS 3300, the XGS 136 and a plain OPNsense, with the
  page's photographs at the end.
- **Microsoft OOXML not measured** - libmagic's own word (its source), not yet named by Suricata for a
  sample.
- **rules for SMTP, FTP, SMB and NFS** - not measured, so not written: one rule a protocol for the lab
  first.
- **what a blocked download that a policy change lets through again does** - not measured yet.
- **IPS on the XGS 136** - phase 0 could not run it there: its Port8 is at MTU 9000, which netmap's
  emulated adapter refuses.
- **a new file loaded by a live reload, and an Apply while Suricata starts** - phase 0 started Suricata with
  its file in place, then reloaded a changed one; a first file added to a running Suricata, the follower
  after a start, and what filemagic costs Suricata's processor are for the lab.
- **a removal while a long Suricata start is under way** - the removal asks once more where the start ended
  within its 30-s wait; past it, Suricata keeps the plugin's rules until its next reload or restart.

## What is tested

On 2026-11-20, from this branch, away from an appliance - the checks, run under Python 3.14, PHP 8.5 and
node 24 (pyflakes under Python 3.11):

- **the rules** - `tools/test-rules.py`, 131 checks: types.json as the scripts take it - every sid once
  inside the block, each text and extension of a form a rule takes whole, each text the lab measured in
  what `file` printed - and a file refused for each of 21 faults planted in a copy, a text or an id ending
  in a newline and a rev that is no whole number among them; the model's XML in step with it; the rules of
  each setting in the form the lab measured, each read back by Suricata's grammar for these keywords and as
  OPNsense's rule cache reads a rule (core 26.7.9's `list_rules()`); a rule whose sid another rules file
  has, left out and named; the file written beside itself and renamed, never under a name ending in
  `.rules`; the reload asked where the file changed and where its installed copy does not match it, never
  where the Intrusion Detection is off; Suricata's log as OPNsense keeps it - its day files, on a quiet day
  with `latest.log` still on yesterday's, a file rotated within its day, none at all, local logging off -
  read from the mark for its reload complete, a refused rule of this file and Suricata 8.0.8's own words
  for a failed reload; the reload kept and read again at the next Apply - a slow one not asked again, nor
  one under way, one lost after 15 minutes asked again; an Apply while Suricata starts, the start ending in
  the wait or past it, and the follower asking again once it has started; the removal, its fallback and a
  removal during a start; a configuration and a types.json that cannot be read, answered with nothing
  changed;
- **the page's status** - `tools/test-status.py`, 47 checks with stand-ins for configctl, sysctl and
  ifconfig: the Intrusion Detection's mode, interfaces and Suricata's state with its last error since it
  started, from today's file while `latest.log` still names yesterday's; Block offered in IPS mode only and
  not while os-xgs-npu says uninspected, with the reason; os-xgs-npu's MTU list taken for its front ports -
  told apart where Suricata starts and cuts long frames - and the plugin's own check for a lagg and without
  os-xgs-npu; every answer of os-xgs-npu or of the rule cache that is no object - an empty list, nothing, a
  timeout - taken as not read; the last reload as Suricata's log says of it now; the rules as installed,
  changed by a policy, turned off in Rules, not installed yet, refused at a reload or a start and still
  said after an Apply that asked nothing; By content or By extension saved and not applied; a rule of
  another file inside the block;
- **the matches** - `tools/test-matches.py`, 22 checks: the query as Alerts asks it, its filter holding the
  block's ids alone; one row a file, the drop record not counted again, another file's alert left out; the
  network's text kept as text, and libhtp's placeholder for a request not seen given as no URL and no name;
  today by the firewall's clock; the answer kept while eve.json does not change; every answer that is no
  object said;
- **the model and the page's API** - `tools/test-model.php`, 5 checks, and `tools/test-mvc.php`, 30, with
  stand-ins of OPNsense's MVC: every type in types.json's order with its row or the defaults; a type's
  dialog, its name the type's whatever is posted; a type types.json has not refused, nor an id ending in a
  newline; Apply by POST only; the Matches grid; an answer that is no object said;
- **the page's script** - `tools/test-page.py`, 55 checks under node with a stand-in jQuery: the cards and
  each quiet line in every state above, a value as the API escapes it made plain; the Types grid's
  formatters, In force in each case - never "as set" for a change not applied, a reload not loaded, a rule
  refused or one not written; Block not offered in the dialog where it would not block; the Matches grid,
  what the network sent never put into an attribute; Apply from each tab and the line it leaves;
- **the installation** - `tools/test-install.py`, 38 checks in a temporary root: every file laid down with
  its mode and taken away by the removal and by the package's, the rules taken out of the Intrusion
  Detection first - by the plugin's script, or where configd did not, by the Intrusion Detection's own
  reload run directly, the file, its installed copy or its line left - the menu at XGS 65 or under
  Services: Intrusion Detection, nothing copied with a syntax error, the model's migrations run by an
  install and an update as by the package's, the install going on where they fail, the Matches read by
  the version before thrown away by an install and by the package's, nothing done by the package's
  removal in an upgrade, the package's description;
- **the self-update** - `tools/test-self-update.py`, 53 checks, as os-blocklists has it, and a
  repository with no release said as none, not as a failure;
- **the strings** - `tools/check-strings.py`: each of the 123 strings the GUI shows is in `source.json`;
  32 have their Arabic in opnsense-arabic already, the other 91 wait for it there;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), the map of
  the types' texts current (`tools/gen-data-strings.py --check`), `php -l`, `py_compile` and pyflakes,
  `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and the page kit (kit).

On the appliances, before this code: phase 0's lab (2026-11-19, OPNsense 26.7.9, Suricata 8.0.8) ran
twenty rules of its own - one for each text and extension of a sample, in the form these rules take - from
the same directory, with thirteen inert samples served over HTTP:

- **built in** - Suricata 8.0.8 with libmagic support, linked to FreeBSD's libmagic; `file` 5.46; the rules
  file named in `installed_rules.yaml` and its rules loaded with no error, on the second XGS 3300 and the
  XGS 136;
- **libmagic's words** - PE32 executable, Zip archive data, Microsoft Word, Excel and PowerPoint 2007+,
  PDF document, Android package (APK); the documents with macros named exactly as their plain forms; a
  PowerShell and a JavaScript file plain ASCII text;
- **IPS through netmap with Inspect, then hardware, the second XGS 3300** - every sample in its own
  connection alerted: 22 alerts for 13 samples, each by its content and its extension where it has both,
  but the 168-byte zip, by its extension alone; the thirteen again behind a 2 MiB file in one HTTP/1.1
  connection: none;
- **IDS mode, the second XGS 3300** - 20 of the 22: the xlsm's two were not raised;
- **IDS mode, the XGS 136** - 22 of 22 in their own connections; none behind the 2 MiB file;
- **Block, the second XGS 3300** - exe, zip and pdf turned to drop: the response's header arrived and not a
  byte of the file; each download hung until curl gave up at 15 s, logged as blocked; the other ten
  complete;
- **found on the way** - IPS through netmap on a port at MTU 9000: the kernel refused it ("netmap buf size
  (2048) < device MTU (9000)"), Suricata did not start, the Intrusion Detection's settings said on all the
  while, and the traffic passed uninspected - the case the page now names.

Not tested: this plugin on an appliance or a plain OPNsense, and the page in a browser.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-filetypes`, and there is no
release yet.

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies `src/`
onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Services: Intrusion
Detection without), tells configd, runs the model's migrations as the package's post-install does
(`run_migrations.php OPNsense/FileTypes`), and runs the page's Apply - off by default, so a first install
writes no rule. Safe to run again: the settings in config.xml are kept, and an update with the plugin on writes the
rules again. No package is needed beside it: Suricata, Python and PHP are OPNsense's own.

`sh install/uninstall.sh` takes the rules file out of the Intrusion Detection's rule directory and reloads
its rules without it first - through configd, or where configd does not answer, by the Intrusion
Detection's own reload run directly - then removes the plugin's files, its menu entry, the page as PHP
compiled it and its state. The settings stay in config.xml.

**From a package**, once there is a release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its *Plugins*
tab, where an os-xgs-npu that lists this plugin is installed, or by running
`/usr/local/opnsense/scripts/filetypes/self-update.py` (`check` to ask). A release is installed only as its
owner signed it (`release.json` and its Ed25519 signature, the public key in `release-keys/`), only forward,
by the `install/install.sh` it carries. No cron entry runs it. Until the first release is published, a
check says "no release is published yet" (status `none`), not a failure.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where Suricata alone, on the interfaces the Intrusion Detection gives it, sees the files, and the page says so.

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
