# Detecting AI-operated intrusions on the wire, and measuring it honestly

*Draft blog post. Numbers are from the synthetic Aegis dataset; see the caveats
at the end before quoting them.*

Every week brings another demo of an LLM agent working through a capture-the-
flag box on its own: enumerate, try an exploit, read the error, adjust, try
again. Defenders reasonably ask what that looks like from the network, and
whether their sensors can tell an agent from a person or a scanner.

Aegis started as an answer built on a pretty idea: LLM token streams have a
rhythm, so time the packets and you can spot AI traffic, maybe even name the
model. We built a labeled dataset to check that idea and it did not survive.
This post covers what replaced it, how we measured it, and what we still
don't know.

## The idea that failed

The first version timed the gaps between server packets in each flow and
matched them against "model fingerprint" profiles. On 192 labeled test
scenarios it found **none** of the agent intrusions, flagged **every** human
attacker as AI, and raised 3.6 false alerts per host per week on ordinary
traffic: video calls, games, downloads and streaming all have regular packet
timing too. Token timing on the wire is shaped by TLS record batching, server
buffering and HTTP/2 far more than by the model. The fingerprint table is gone
from the defaults and the old rules now sit behind a research flag.

## What works instead

An agent intrusion leaves several kinds of evidence, and none of them needs a
model fingerprint.

**The agent has to reach a model.** Hosts that talk to LLM APIs, proxies or
inference servers show up in TLS SNI, DNS answers, provider IP ranges, JA4
fingerprints and HTTP paths. The hard part is not detection but relevance:
half your developers use these services legitimately. Aegis checks every hit
against an inventory of approved hosts. For endpoints it does not know, it
looks at the shape of the exchange (a short request, then a long run of small
server records with token-like pacing).

**The agent works a target differently from a person and from a scanner.**
Over HTTP, an agent keeps a steady machine pace without the rests a person
takes, and it adapts: retries after errors, variants of the same request,
walks through parameter values. A scanner is fast too, but it does not adapt,
and it collects a lot of 404s. Over SSH, the difference is starker: people
type, so keystrokes arrive as small packets a few hundred milliseconds apart
with echoes; an agent sends whole commands in one packet, a few seconds
apart, for as long as the task runs.

**Implants call home.** Beacon detection is old news, and RITA does it well.
What matters is scoring per source and destination across connections and
days, and taking out the traffic that makes timing detectors noisy: media
streams, bulk transfers, keepalives, and anything allowlisted.

**Signals on one host add up.** LLM egress alone is a policy question. LLM
egress plus agent-like activity against an internal target, plus a beacon, on
the same host within a week, is an incident. Aegis keeps history in SQLite and
raises a correlated lead when independent signals coincide.

## Measuring it

None of that means anything without numbers, so Phase 0 of the work was a
labeled dataset and a scorer, before any detector changed. The dataset has 24
scenario classes: agent web and SSH intrusions, compromised hosts, two kinds of
beacons, unapproved LLM use, people attacking by hand, scripted scanners, and
15 kinds of benign traffic (VoIP, video calls, games, websockets, OS updates,
streaming, browsing, approved LLM use, chat sites, telemetry, health checks,
SSH admin and automation). Each scenario has a pcap, logs and ground-truth
labels. `aegis eval` reports recall per detector and class, false alerts per
host-week, LLM egress precision, and how often scanners and people are called
AI. CI regenerates the dataset and fails if a number gets worse.

On the 192-scenario held-out split:

| | Agent intrusion recall | Benign false alerts / host-week | People called AI | Scanners called AI |
|---|---|---|---|---|
| Old cadence engine | 0.00 | 3.58 | 100% | 0% |
| Aegis, untuned | 1.00 | 2.37 | 0% | 0% |
| Aegis, with inventory and allowlist | 1.00 | 0.04 | 0% | 0% |

The middle row is the most useful one: without being told which hosts may use
LLM services and which periodic traffic is expected, Aegis is noisy. The tuning
step is not optional.

We also ran real Zeek 9 and Suricata 7 over the same captures. With a small
Zeek package that logs per-packet timing, results on Zeek logs match the raw
captures. Without it (stock Zeek or Suricata), SSH agents and beacons hidden
inside one long connection are invisible, because the logs do not carry the
timing. Running real Zeek also caught a bug: Zeek truncates log fields at 4096
bytes, which silently cut long SSH sessions short until the package learned to
split them.

## Against the tools you already run

On the same captures, RITA v5 found every periodic HTTPS beacon and the
beacons on compromised hosts, but it analyzes internal-to-external traffic, so
an agent attacking an internal server produces nothing in RITA, and it cannot
see a beacon inside a single connection. Its false alerts were telemetry and
update traffic. Stock Zeek notices fired SQL-injection notices on two scanners
and one agent and nothing else. Neither tool was built for this problem; the
point is that the gap is real.

## What we don't know yet

All of the above is measured on synthetic traffic that we generated, with
thresholds tuned on a separate split from the same generator. That proves the
pipeline works end to end and gives CI something to hold the line on. It says
nothing about your network. Real agent frameworks, real people and real benign
software will be messier, and the false-alert rate in particular is the number
most likely to move.

The next step is lab captures: real agent tools against lab targets, the same
tasks done by hand, and a few days of ordinary office traffic, labeled with
`aegis dataset label` and released quarterly with the scorer. If you can share
captures (headers and handshakes are enough), we would like to hear from you.

Aegis is open source: install, Zeek package, Security Onion notes and the full
benchmark are in the repository.
