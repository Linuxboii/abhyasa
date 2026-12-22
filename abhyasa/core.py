"""Generate synthetic attack telemetry with ground truth, and score detections against it."""

import random
from dataclasses import dataclass
from datetime import timedelta, timezone
from urllib.parse import quote

BROWSERS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
]
PAGES = ["/", "/about", "/products", "/products/42", "/cart", "/search?q=blue+shoes", "/assets/app.css",
         "/assets/app.js", "/blog/select-a-union-rep", "/help/reset-password", "/api/v1/items?page=2"]
USERS = ["asha", "ravi", "meera", "deploy"]


@dataclass(frozen=True)
class Event:
    when: object
    log: str          # auth or web
    text: str
    ip: str
    scenario: str     # "" for normal traffic


class World:
    """Seeded randomness plus documentation-only addresses (RFC 5737)."""

    def __init__(self, seed, start, minutes):
        self.rng = random.Random(seed)
        self.start = start.astimezone(timezone.utc)
        self.minutes = minutes
        self.pool = [f"203.0.113.{n}" for n in range(1, 255)]
        self.friends = [f"198.51.100.{n}" for n in range(1, 255)]
        self.rng.shuffle(self.pool)
        self.rng.shuffle(self.friends)
        self.pid = 2000

    def attacker(self):
        return self.pool.pop()

    def moment(self):
        return self.start + timedelta(seconds=self.rng.uniform(0, self.minutes * 60))

    def step(self, when, low, high):
        return when + timedelta(seconds=self.rng.uniform(low, high))


def auth(world, when, ip, message, scenario="", proc="sshd"):
    world.pid += 1
    stamp = when.strftime("%b ") + f"{when.day:2d}" + when.strftime(" %H:%M:%S")
    return Event(when, "auth", f"{stamp} web1 {proc}[{world.pid}]: {message}", ip, scenario)


def web(world, when, ip, target, status, scenario="", agent=None, method="GET", size=None):
    size = world.rng.randint(300, 9000) if size is None else size
    agent = agent or world.rng.choice(BROWSERS)
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return Event(when, "web", f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} {size} "-" "{agent}"', ip, scenario)


def ssh_bruteforce(w):
    ip, when = w.attacker(), w.moment()
    for _ in range(w.rng.randint(30, 60)):
        user, port = w.rng.choice(["root", "admin", "oracle"]), w.rng.randint(30000, 60000)
        prefix = "" if user == "root" else "invalid user "
        yield auth(w, when, ip, f"Failed password for {prefix}{user} from {ip} port {port} ssh2", "ssh-bruteforce")
        when = w.step(when, 0.3, 2)


def ssh_spray(w):
    ip, when = w.attacker(), w.start
    for user in USERS * 2:
        port = w.rng.randint(30000, 60000)
        yield auth(w, when, ip, f"Failed password for {user} from {ip} port {port} ssh2", "ssh-spray")
        when = w.step(when, w.minutes * 4, w.minutes * 6)


def ssh_compromise(w):
    ip, when = w.attacker(), w.moment()
    for _ in range(9):
        yield auth(w, when, ip, f"Failed password for deploy from {ip} port {w.rng.randint(30000, 60000)} ssh2", "ssh-compromise")
        when = w.step(when, 1, 4)
    yield auth(w, when, ip, f"Accepted password for deploy from {ip} port 51515 ssh2", "ssh-compromise")
    when = w.step(when, 5, 20)
    yield auth(w, when, ip, "deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
               "ssh-compromise", "sudo")


def web_sqli(w):
    ip, when = w.attacker(), w.moment()
    for payload in ("1'", "1 OR 1=1", "1 UNION SELECT NULL,NULL", "1 UNION SELECT user,pass FROM users", "1 AND SLEEP(5)"):
        for _ in range(3):
            yield web(w, when, ip, "/products?id=" + quote(payload), w.rng.choice([200, 500]), "web-sqli")
            when = w.step(when, 0.5, 3)


def web_traversal(w):
    ip, when = w.attacker(), w.moment()
    for depth in range(2, 9):
        slash = w.rng.choice(["../", "%2e%2e%2f", "%252e%252e%252f"])
        yield web(w, when, ip, "/download?file=" + slash * depth + "etc/passwd", w.rng.choice([400, 403, 200]), "web-traversal")
        when = w.step(when, 0.5, 4)


def web_scan(w):
    ip, when = w.attacker(), w.moment()
    for name in ("admin backup .env .git/config old test wp-login.php phpmyadmin config.bak db.sql api console status "
                 "private tmp logs setup install shell.php server-status users upload dump debug metrics").split():
        yield web(w, when, ip, "/" + name, 404, "web-scan", size=153)
        when = w.step(when, 0.05, 0.4)


def web_stuffing(w):
    ip, when = w.attacker(), w.moment()
    for n in range(40):
        yield web(w, when, ip, "/login", 302 if n == 31 else 401, "web-stuffing", method="POST", size=210)
        when = w.step(when, 0.5, 2)


SCENARIOS = {
    "ssh-bruteforce": (ssh_bruteforce, "auth", "T1110.001", "One address guesses passwords quickly"),
    "ssh-spray": (ssh_spray, "auth", "T1110.003", "One address tries many users, minutes apart"),
    "ssh-compromise": (ssh_compromise, "auth", "T1078", "Failures, then a login, then sudo reads /etc/shadow"),
    "web-sqli": (web_sqli, "web", "T1190", "SQL injection probes with a normal browser User-Agent"),
    "web-traversal": (web_traversal, "web", "T1190", "Path traversal with single and double encoding"),
    "web-scan": (web_scan, "web", "T1595.003", "Wordlist scan that produces a burst of 404s"),
    "web-stuffing": (web_stuffing, "web", "T1110.004", "Credential stuffing against a login form"),
}


def background(w, count):
    for _ in range(count):
        ip, when = w.rng.choice(w.friends[:40]), w.moment()
        if w.rng.random() < 0.85:
            yield web(w, when, ip, w.rng.choice(PAGES), w.rng.choices([200, 304, 404], [90, 7, 3])[0])
        else:
            user, port = w.rng.choice(USERS), w.rng.randint(30000, 60000)
            # People mistype passwords too; a detector must tolerate that.
            if w.rng.random() < 0.2:
                yield auth(w, when, ip, f"Failed password for {user} from {ip} port {port} ssh2")
                when = w.step(when, 3, 8)
            yield auth(w, when, ip, f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:abc")


def generate(names, seed, start, minutes=60, noise=300):
    """Return (events in time order, truth document)."""
    w = World(seed, start, minutes)
    events = list(background(w, noise))
    truth = []
    for name in names:
        made = list(SCENARIOS[name][0](w))
        events += made
        truth.append({"scenario": name, "technique": SCENARIOS[name][2], "log": SCENARIOS[name][1], "ip": made[0].ip,
                      "events": len(made), "first": made[0].when.isoformat(), "last": made[-1].when.isoformat()})
    events.sort(key=lambda e: e.when)
    benign = sorted({e.ip for e in events if not e.scenario})
    return events, {"seed": seed, "attacks": truth, "benign_ips": benign}


def score(truth, flagged, log=None):
    """Compare flagged addresses with the truth, optionally for one log only."""
    attacks = [a for a in truth["attacks"] if log in (None, a["log"])]
    bad = {a["ip"] for a in attacks}
    flagged = set(flagged)
    hit = bad & flagged
    false = sorted(flagged & set(truth["benign_ips"]))
    unknown = sorted(flagged - set(truth["benign_ips"]) - {a["ip"] for a in truth["attacks"]})
    wrong = len(flagged) - len(hit)
    return {
        "attacks": [{**a, "detected": a["ip"] in flagged} for a in attacks],
        "false_positives": false, "unknown": unknown,
        "precision": len(hit) / (len(hit) + wrong) if flagged else 0.0,
        "recall": len(hit) / len(bad) if bad else 0.0,
    }
