import re
import sqlite3
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI()
DB = "scamshield.db"

SAMPLE = {
    "Thanjavur": {"Fake bank or KYC message": 8, "Prize or lottery": 5, "Fake job or investment": 4, "Suspicious link": 3},
    "Trichy": {"Fake job or investment": 7, "OTP asked": 4, "Parcel or police threat": 3},
    "Chennai": {"OTP asked": 12, "Suspicious link": 10, "Parcel or police threat": 7, "Fake job or investment": 5},
    "Madurai": {"Prize or lottery": 6, "Fake bank or KYC message": 5, "Suspicious link": 3},
    "Coimbatore": {"Fake job or investment": 9, "OTP asked": 5, "Suspicious link": 4},
    "Salem": {"Fake bank or KYC message": 5, "Prize or lottery": 4},
}


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
    con.execute(
        """CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT, district TEXT, sender TEXT, details TEXT,
            amount INTEGER DEFAULT 0,
            created TEXT DEFAULT CURRENT_TIMESTAMP)"""
    )
    if con.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 0:
        for district, types in SAMPLE.items():
            for t, n in types.items():
                for _ in range(n):
                    con.execute("INSERT INTO reports (type, district) VALUES (?, ?)", (t, district))
    con.commit()
    con.close()


init_db()


class MessageIn(BaseModel):
    text: str


class LinkIn(BaseModel):
    url: str


class ReportIn(BaseModel):
    type: str
    district: str
    sender: str = ""
    details: str = ""
    amount: int = 0


RULES = [
    (r"congratulation|you have won|winner|lottery|prize|lucky draw", 30, "Prize or lottery bait"),
    (r"\botp\b|\bpin\b|cvv|password", 25, "Asks for OTP, PIN or password"),
    (r"kyc|blocked|suspend|freez|deactivat", 25, "Fake account block or KYC threat"),
    (r"urgent|immediately|last chance|expire", 15, "False urgency"),
    (r"https?://|bit\.ly|tinyurl|t\.me|wa\.me", 20, "Contains a link"),
    (r"arrest|police|cbi|customs|parcel|courier|digital arrest", 25, "Police or parcel threat"),
    (r"refund|cashback|reward point", 12, "Refund or reward bait"),
    (r"work from home|part.?time job|investment|double your", 20, "Easy-money offer"),
    (r"processing fee|registration fee|send money", 20, "Asks you to pay first"),
    (r"பரிசு|வாழ்த்துக்கள்|ஓடிபி|உடனடியாக|லிங்க்", 25, "Tamil scam keywords"),
]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at"}


def verdict_for(score):
    if score < 25:
        return "Looks safe"
    if score < 55:
        return "Be careful"
    return "High risk"


@app.post("/check-message")
def check_message(data: MessageIn):
    score = 0
    reasons = []
    for pattern, points, reason in RULES:
        if re.search(pattern, data.text, re.IGNORECASE):
            score += points
            reasons.append(reason)
    score = min(score, 100)
    return {"score": score, "verdict": verdict_for(score), "reasons": reasons}


@app.post("/check-link")
def check_link(data: LinkIn):
    url = data.url.strip()
    parsed = urlparse(url if re.match(r"^https?://", url, re.I) else "http://" + url)
    host = (parsed.hostname or "").lower()

    if "." not in host:
        return {"score": 40, "verdict": "Be careful",
                "reasons": ["This does not look like a valid link"]}

    checks = [
        (host in SHORTENERS, 30, "Shortened link hides the real site"),
        (bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)), 40, "Uses a number address, not a website name"),
        (url.lower().startswith("http://"), 15, "Not secure (no https)"),
        (len(host) > 30 or host.count(".") > 3, 20, "Very long or odd web address"),
        (host.count("-") >= 2, 15, "Many hyphens in the name"),
        (bool(re.search(r"\.(xyz|top|click|loan|work|icu|tk|cf|gq|buzz)$", host)), 25, "Risky website ending"),
        (bool(re.search(r"login|verify|update|kyc|secure|bank|gift|prize|reward|refund", url, re.I)), 20, "Words used to trick you (login, verify, gift)"),
        ("@" in url or "xn--" in host, 25, "Disguised address"),
    ]
    score = 0
    reasons = []
    for hit, points, reason in checks:
        if hit:
            score += points
            reasons.append(reason)
    score = min(score, 100)
    return {"score": score, "verdict": verdict_for(score), "reasons": reasons}


@app.post("/report")
def add_report(data: ReportIn):
    con = db()
    cur = con.execute(
        "INSERT INTO reports (type, district, sender, details, amount) VALUES (?, ?, ?, ?, ?)",
        (data.type, data.district, data.sender, data.details, data.amount),
    )
    con.commit()
    new_id = cur.lastrowid
    con.close()
    return {"ok": True, "id": new_id}


@app.get("/heatmap")
def heatmap():
    con = db()
    rows = con.execute(
        "SELECT district, type, COUNT(*) AS n FROM reports GROUP BY district, type"
    ).fetchall()
    con.close()

    by_district = {}
    for r in rows:
        d = by_district.setdefault(r["district"], {"total": 0, "counts": {}})
        d["total"] += r["n"]
        d["counts"][r["type"]] = r["n"]

    result = []
    for name, d in by_district.items():
        top = sorted(d["counts"].items(), key=lambda x: -x[1])[:4]
        types = [{"name": k, "pct": round(v * 100 / d["total"])} for k, v in top]
        result.append({"district": name, "total": d["total"], "types": types})
    result.sort(key=lambda x: -x["total"])
    return result


app.mount("/", StaticFiles(directory="static", html=True), name="static")