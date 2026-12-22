# abhyasa

Practise detection engineering: generate realistic attack logs with an answer key, then score your rules.

**Hat:** Purple (attack simulation and detection validation)

## The name

*Abhyasa* (अभ्यास) is Sanskrit for "practice", the steady repetition that builds skill.

## Why

How do you know that your detection rule works? Waiting for an attacker is a poor test, and attacking your own server takes time and permission. `abhyasa` writes SSH and web logs that contain known attacks hidden in normal traffic, and keeps an answer key. Run any detector on them and get its precision and recall.

## Features

- Seven scenarios mapped to MITRE ATT&CK techniques.
- Background traffic with traps: mistyped passwords, ordinary 404s, and a blog post called `select-a-union-rep`.
- The same seed and start time always give the same logs, so results can be compared after a rule change.
- `score` reads IP addresses from any text, so it works with the output of nearly every tool.
- Exit code 1 when recall drops, which makes detection rules testable in CI.

## Install

Python 3.11 or newer, standard library only.

```sh
git clone https://github.com/Linuxboii/abhyasa
cd abhyasa
pip install .
```

Or run it from the checkout without installing: `python -m abhyasa --help`.

## Usage

```sh
abhyasa list                                        # scenarios
abhyasa generate -o range                           # all scenarios, last hour
abhyasa generate -s ssh-spray -s web-sqli --seed 9  # a chosen mix
abhyasa generate --noise 20000 --minutes 1440       # a busy day
my-detector range/access.log | abhyasa score range/truth.json --log web
abhyasa score range/truth.json flagged.txt --min-recall 0.8
```

## Walkthrough

See what is available:

```console
$ abhyasa list
SCENARIO        LOG   ATT&CK     WHAT IT LOOKS LIKE
--------------  ----  ---------  -----------------------------------------------------
ssh-bruteforce  auth  T1110.001  One address guesses passwords quickly
ssh-spray       auth  T1110.003  One address tries many users, minutes apart
ssh-compromise  auth  T1078      Failures, then a login, then sudo reads /etc/shadow
web-sqli        web   T1190      SQL injection probes with a normal browser User-Agent
web-traversal   web   T1190      Path traversal with single and double encoding
web-scan        web   T1595.003  Wordlist scan that produces a burst of 404s
web-stuffing    web   T1110.004  Credential stuffing against a login form
$ echo $?
0
```

Generate a data set:

```console
$ abhyasa generate -o range --seed 4 --start 2026-12-14T09:00
range/auth.log: 115 lines
range/access.log: 344 lines
range/truth.json: 7 attacks, 40 benign addresses
$ echo $?
0
```

Now write a first detector. This one flags any address with more than 20 failed SSH passwords:

```sh
grep 'Failed password' range/auth.log | grep -oE '([0-9]+\.){3}[0-9]+' \
  | sort | uniq -c | awk '$1 > 20 {print $2}' > flagged.txt
```

```console
$ abhyasa score range/truth.json flagged.txt --log auth
RESULT  SCENARIO        ATT&CK     ADDRESS       EVENTS
------  --------------  ---------  ------------  ------
caught  ssh-bruteforce  T1110.001  203.0.113.61  42
MISSED  ssh-spray       T1110.003  203.0.113.78  8
MISSED  ssh-compromise  T1078      203.0.113.27  11

precision 100%, recall 33%
$ echo $?
1
```

The rule catches the loud attack and misses the two that matter more. The slow spray needs a longer window that counts distinct users. The compromise needs a rule for "success after several failures". Improve the rule and score it again.

## Files

| File | Content |
| --- | --- |
| `auth.log` | Syslog lines from `sshd` and `sudo` |
| `access.log` | Combined log format, as written by Nginx and Apache |
| `truth.json` | Scenario, technique, address and time range of each attack, plus all benign addresses |

## How scoring works

- **Recall** is the share of attacks whose address was flagged. Low recall means missed attacks.
- **Precision** is the share of flagged addresses that were attackers. Low precision means wasted analyst time.
- With `--log`, attacks in the other log are not expected, but flagging them still counts against precision.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Finished, and recall reached `--min-recall` |
| 1 | Recall below `--min-recall` (default 1.0) |
| 2 | Bad arguments or unreadable file |

## Limitations

- Synthetic traffic is cleaner than real traffic. A rule that passes here still needs tuning on your own logs.
- Each attack uses one address. Distributed attacks are not modelled.
- Scoring is per address, not per event.

## Responsible use

Only text files are produced. No network traffic is sent and no system is touched, and every address comes from the ranges reserved for documentation (RFC 5737). Keep generated logs out of production log stores, where they could be mistaken for a real incident.

## Tests

```sh
python -m unittest
```

## License

MIT. See [LICENSE](LICENSE).
