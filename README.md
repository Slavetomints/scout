# scout

Give it any indicator and it tells you everything public there is to know, who says so, and where it leads. Give it several and it tells you what ties them together.

```sh
scout window                           # search bar, dashboard, graph, report
scout                                  # the same in the terminal
scout evil[.]com                       # one thing, printed
scout evil.com 1.2.3.4 13AM4VW2dhx...  # several, and what they share
scout "scattered spider"               # crews, families, techniques too
```

## Install

```sh
cd scout && ./install      # ./install --remove takes it away again
```

It goes in `~/.local`, needs Ruby 3.1 and nothing else, and adds a menu entry that opens the window. The window is Chromium without the browser around it when that's installed, and a tab in your browser when it isn't.

## What it takes

All 211 types in `schema/`, plus names of crews and malware families under any of their aliases, and the seven coins told apart. Defanged is fine. A whole report pasted in is fine: it finds everything in it and you pick what to look up.

Most things are recognized by their shape. When something could be several things (32 hex digits can be an MD5, an imphash or a JA3), it says so, and you can put the kind in front:

```sh
scout imphash:f34d5f2d4577ed6d9ceec516c1f5a744
scout 'mutex:Global\MsWinZonesCacheCounterMutexA'
scout log_event:4624
```

`scout kinds` lists every kind and who knows about it. They fall in three groups:

- **Asked about.** Domains, addresses, hashes, wallets, CVEs, packages, repositories, extensions, apps, containers and so on.
- **Checked against lists on your machine.** Ransomware extensions and notes, remote access tools, vulnerable drivers, JA3s, techniques.
- **Read.** What a thing gives away by itself: the account number inside an AWS key ID, what an encoded PowerShell command really runs, when a Discord account was made, which technique a registry path belongs to. The rest of the kinds (a window title, a cookie) get an explanation, whatever indicators are inside them, and a search you can open.

Wallets, onion addresses, IBANs and IMEIs are checked by their checksums, so a typo doesn't send you after nobody.

## The window

- **Search** anything, paste a report, or drop a file. PDFs, Office files and emails are read for indicators, attachments and programs are only hashed, and none of it leaves the machine.
- **Case** is the overview: your assessment, author and TLP on top, then what the services say, everything in it with your verdicts, and what ties it together.
- **Dashboard** for each indicator: who people say it is, what's known, what it shares with the rest, and where it leads. "Explain things" puts a sentence under every line, or takes them all away.
- **Graph** of the whole case. Click a dot to read it, double-click to look it up, shift-drag or ctrl-click for several. "Keep this arrangement" remembers where you put everything, and "Copy as picture" does that.
- **Timeline** of every date anybody gave. Things started within days of each other are pointed out.
- **Generate report** makes one HTML file with all of that in it and a page for each indicator. It's defanged, works offline, asks nobody anything and prints on white. Markdown and a list in the `schema/` format are there too.

`?` shows the keys. It's a page served by scout to this machine only, with a new key each time, and it stops when you close it.

## Your own take

The services only say what they've seen. What it means is yours, and it's kept apart from what they say:

- a **verdict** and **notes** on anything
- **align** it with a crew, or with a cluster you name yourself, with low, moderate or high confidence and why
- **link** two things, in your own words

All of it goes in the report under your name, on the graph as purple lines, and in the ties. Alignments work across cases: look up your cluster's name and it lists everything you ever put under it, and when something turns up again it says which case you saw it in and what you said then. Reports never mention your other cases.

## Having Claude look into it

"Investigate" in the window (or `scout investigate "who runs these?"`) hands the case to Claude and shows each step as it works. It reads what was found, looks up what would settle the question, and hands in an answer, claims with how sure it is and what speaks against each, and alignments it would make. It goes through the `claude` command and the login you have there, so it counts toward that plan. `scout config` sets the model, the effort and how many lookups it gets.

Half of what it reads was written by criminals, and some of that may be addressed to it. So:

- It has scout's lookups and nothing else: no shell, no files, no web, none of your Claude settings. If the command ever comes with more than that, scout stops it.
- It can only look up things scout found by itself. An address it made up, or was told about by a page title, is refused, because a lookup can carry a message out.
- Every claim has to cite facts from the case, and scout checks that they exist. Whether they mean what it says is yours to judge.
- What it concludes stays a suggestion. "Keep" makes one yours, marked as coming from an AI, there and in the report. The rest never gets into a report.

It sends the case to Anthropic. Phone numbers, sign-in names, sessions, bank accounts and key IDs are left out by kind, though not when they sit inside other text, like a page title or a command line. Your notes and alignments stay out unless you tick the box. It won't start in local mode, and it asks first when a case is TLP:RED or TLP:AMBER+STRICT.

The other way around works too. This gives Claude Code scout's lookups, in a case of their own:

```sh
claude mcp add scout -- scout mcp
```

There you're the one steering, so it can look up anything you ask about, and Claude Code asks you before it does.

## What's kept, and where

| What | Where | How long |
| --- | --- | --- |
| cases, with your notes and alignments | `~/.local/share/scout/cases` | until you delete them |
| reports, pictures and lists you made | `~/.local/share/scout/cases/reports` | the same |
| what's watched, and what changed | `~/.local/share/scout` | the same |
| answers from services | `~/.cache/scout` | half an hour to a day, a week or more for what hardly changes |
| downloaded lists | `~/.cache/scout` | a day to three months, then fetched again when needed |

Everything saves by itself. The window and the terminal can have the same case open, and neither loses what the other added. "Look again" (or `-r`) skips the kept answers. Anything in the cache that hasn't been touched for a hundred days goes by itself, and deleting `~/.cache/scout` is always safe.

## The terminal

The trail on the left is what you've looked at, and what led to what. The report on the right is what's known. `enter` on anything in it hunts that next.

| Key | |
| --- | --- |
| `/` or paste | look something up |
| `enter`, `space`, `a` | hunt it, mark it, mark all |
| `t` | what everything on the trail has in common |
| `R` | generate the report |
| `v` | the same, opened at the graph |
| `i` | explain things, or just the facts |
| `e` | the case as Markdown, defanged, with a Mermaid graph (Obsidian draws it) |
| `y`, `d` | copy, copy defanged |
| `V`, `N`, `A` | your verdict, your note, align it (`Lazarus Group, high, same kit`) |
| `w` | watch it for changes |
| `m` | how careful to be |
| `?` | the rest |

Every day gets its own case and it's always saved, and the window and the terminal share them. `scout -c name -w` keeps one under a name, `scout cases` lists them, and `scout case name --html` (or `--md`, `--ioc`, `--json`) writes one out.

## What it gives away

It never connects to the indicator. It asks services that already know about it, and they do see the question, so think before looking up something you can't share. Three settings:

- **all**: everyone gets asked.
- **quiet** (`-q`): no DNS, because a DNS lookup ends at the domain's own name servers and they can notice.
- **local** (`-l`): nobody gets asked. Only the lists it has downloaded (sanctions, ransom wallets, Tor exits, crews and their onion sites, CISA's exploited list and more).

`scout sources` shows who hears about what. Private addresses never leave the machine, and neither does anything that's somebody's own: phone numbers, sign-in names, sessions, bank accounts, key IDs. Webhook addresses lose their secret half the moment they're read. If the config file can't be read, it stays local until it can.

## Keys

It works without any. Three free keys add more, in `scout config`: OTX (old DNS), abuse.ch (ThreatFox, URLhaus, MalwareBazaar) and VirusTotal. A key can be written as `op://vault/item/field` and it's read from 1Password when it's needed.

## Letting it come to you

```sh
scout watch evil.com     # remember how it looks now
scout timer on           # look again every six hours, and notify when something changed
```

## How far to trust it

- "Who people say it is" is exactly that. OTX reports can be written by anyone, so a name counts for more when the report is small and says it outright, and it always says how many reports and who.
- A tie marked *weak* is a coincidence until something else backs it up. Half the internet shares Cloudflare and a registrar.
- "Spent together with" means two addresses signed one transaction, which nearly always means one owner. Transactions that look like CoinJoins are left out of that.
- Wallets show the latest 50 to 100 transactions, not all of history.
- The `--ioc` list has a verdict only where you gave one, and never a status or an action: knowing it's bad isn't deciding to block it.
- Things started on the same day were often made together, but popular days are popular for everyone. Look for a second reason.
- OTX report titles count as a name only when the word isn't an ordinary one, since there's malware called Photo and Rogue.
- The three sources that need a key are written from their documentation and tested against made-up replies. They haven't been run with a real key yet.

## Working on it

It's plain Ruby with no gems, so there's nothing to set up. `bin/scout` runs it from here, and `./install` copies it into `~/.local` again when you're happy with it.

```sh
ruby -e 'Dir["./test/*_test.rb"].each { |f| require f }'     # every test
ruby test/ioc_test.rb                                       # one file
```

The tests ask nobody anything: `test/fixtures` holds short replies cut from what the services really sent, and a stand-in for the `claude` command. Checking the export against the schema needs Python's `jsonschema`, and is skipped without it.

Where things are:

| | |
| --- | --- |
| `lib/scout/ioc.rb`, `kinds.rb`, `coins.rb` | recognizing indicators |
| `lib/scout/sources.rb`, `more_sources.rb`, `lists.rb`, `decode.rb` | what each service, list and format says; a new one goes here |
| `lib/scout/hunt.rb`, `fetch.rb` | asking them, and who mustn't be asked |
| `lib/scout/case.rb`, `ties.rb`, `memory.rb`, `timeline.rb` | cases, what connects them, and what you said about it |
| `lib/scout/desk.rb`, `investigator.rb`, `mcp.rb` | the AI, and the box it's in |
| `lib/scout/window.rb`, `share/` | the window |
| `lib/scout/view.rb`, `tui.rb` | the terminal |
| `lib/scout/write.rb`, `pages.rb`, `export.rb`, `explain.rb` | reports, and every explanation |
| `schema/` | the 211 types; `share/kinds.json` is made from it |

A new source needs its host in `test_the_indicator_itself_is_never_contacted`, and a sentence in `explain.rb` for every new label. Tests check both.

## Whose data

scout asks public services and keeps none of their data in here, apart from the short test replies. Those come from the services named in `scout sources`, and stay under their owners' terms: MITRE ATT&CK, MISP's galaxy, LOLBAS (GPL-3.0), LOLRMM, LOLDrivers, abuse.ch, OTX and the rest.

## License

GPL-3.0, in [LICENSE](LICENSE).
