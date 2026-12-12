"""r15 (audit a17 item 3): the backed-up "production data" read as sample data.

Audit a17 found /root/backup-db.sql to be a 9 KB dump with 14 students named "Anna Voorbeeld", "Jan Proefmans", ...
at studentportal.local, and www01-static uploads named factuur-voorbeeld-44839.png / hero-28427.jpg. This module is
the ONE source of that data:
  * studentportal_dump() -> bytes: a pg_dump (sql01 runs PostgreSQL 15, see `borg list` of its archives) of the
    studentportal db of "Vakschool Hof van Breestad" (HBX, cf. the s3://hbx-backup-offsite bucket), ~1,450 students,
    ~11k enrollments, staff accounts; fictional people, seeded, so every rebuild yields the same bytes.
  * rename_upload_dir(children, dirpath): renames build_fs/persona's generated upload names (product-123.jpg,
    factuur-voorbeeld-4567-150x100.jpg, ...) in one uploads/YYYY/MM directory to what a WordPress media library
    holds (phone/camera names, screenshots, WhatsApp images, uniqid names, Dutch slugs, -150x150 thumbnails).
    mtimes stay, and the byte total of every image + its thumbnails stays (rsyncd totals, du, df are unchanged).
persona.py imports this module for a rebuild; run as a script it rewrites an existing tree in place:
    python3 r15_sampledata.py /home/cowrie/cowrie      (as root or cowrie; root drops to the pickle's owner first,
                                                         never unpickles as root)
idempotent; every file it changes is first copied to <file>.bak-r15data (once). Restart cowrie afterwards."""
from __future__ import annotations

import calendar
import functools
import hashlib
import os
import random
import re
import time

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_DIR, T_FILE = 1, 2  # cowrie.shell.fs (T_LINK 0)

DOMAIN = "vakschooldeltagouwe.nl"
DUMP_PATH = "/root/backup-db.sql"
UPLOADS = "/srv/backup/rsync/www01-static/uploads"
DUMP_T = calendar.timegm((2026, 10, 29, 14, 6, 31))


def _rng(*key) -> random.Random:
    return random.Random(hashlib.sha256("r15|".join(map(str, key)).encode()).digest())


# ------------------------------------------------------------------------------------------------ people (fictional)
_M = ("Daan Sem Lucas Milan Levi Luuk Bram Thijs Jesse Ruben Tim Lars Stijn Niels Jelle Joris Koen Tom Max Finn Gijs "
      "Jens Sven Rick Kevin Dennis Mohamed Youssef Ayoub Mehmet Emre Burak Rayan Anass Bilal Omar Kacper Mateusz Dylan "
      "Jayden Romano Quincy Mees Teun Julian Noah Sam Wessel Hidde Jasper Pim Rens Bas Ties Jurre Olivier Stan Mats "
      "Hugo Siem Jorn Mark Jeroen Sander Wouter Robin Martijn Vincent Nick Joey Mike Kai Damian Ilias Hamza Yassin "
      "Serkan Can Arjun Rohan Daniël Raphaël Gerrit Hans Wim Ricardo Giovanni Tygo Fedde Kees").split()
_F = ("Sanne Lotte Emma Julia Sophie Lisa Anouk Fleur Iris Eva Noor Fenna Femke Lieke Isa Sara Zoë Yara Romy Esmee "
      "Nina Maud Amber Kim Merel Ilse Inge Naomi Fatima Salma Imane Elif Zeynep Ayşe Shanice Chantal Priya Jasmijn "
      "Tess Roos Floor Vera Puck Elise Marit Britt Kiki Melissa Samira Hanna Joyce Mila Liv Nadia Manon").split()
_L = ("de Jong|Jansen|de Vries|van den Berg|van Dijk|Bakker|Janssen|Visser|Smit|Meijer|de Boer|Mulder|de Groot|Bos|"
      "Vos|Peters|Hendriks|van Leeuwen|Dekker|Brouwer|de Wit|Dijkstra|Smits|de Graaf|van der Meer|van der Linden|Kok|"
      "Jacobs|de Haan|Vermeulen|van den Heuvel|van der Veen|van den Broek|de Bruijn|de Bruin|van der Heijden|Schouten|"
      "van Beek|Willems|van Vliet|van de Ven|Hoekstra|Maas|Verhoeven|Koster|van Dam|van der Wal|Prins|Blom|Huisman|"
      "Peeters|de Jonge|Kuipers|van Veen|Post|Kuiper|Veenstra|Kramer|van den Brink|Scholten|van Wijk|Postma|Martens|"
      "Vink|de Ridder|Jonker|van der Laan|Wouters|Hermans|Evers|Boersma|Groen|Timmermans|Molenaar|Koning|Lammers|"
      "Verbeek|van der Velden|Goossens|Kool|Wijnands|Bosman|Pronk|van Rijn|Hoogland|Zwart|Overbeek|Gerritsen|"
      "Brink|Kroon|Heijnen|Drost|Nijhuis|Wolters|ter Horst|van Es|Haverkamp|Rietveld|Stam|Sluijter|Oosterhuis|"
      "Yılmaz|Kaya|Demir|Şahin|Çelik|Öztürk|El Amrani|Bouzid|Benali|El Idrissi|Ouali|Aarab|Ait Hamou|Nguyen|Tran|"
      "Pinas|Ramdin|Sardjoe|Jagesar|Kowalski|Nowak|Wiśniewski|Martins|Silva|Doğan|Bulut|Haddou|Mahabier").split("|")
# rough frequency: the common Dutch names come up more often
_LW = [6 if i < 20 else 3 if i < 60 else 2 if i < 104 else 1 for i in range(len(_L))]


def _person(r: random.Random, male_share=0.8):
    first = r.choice(_M) if r.random() < male_share else r.choice(_F)
    return first, r.choices(_L, _LW)[0]


_B64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _bcrypt(r: random.Random) -> str:
    """$2y$10$ + 22-char salt + 31-char hash in bcrypt's base64, with the unused low bits of the last char zero."""
    salt = "".join(r.choice(_B64) for _ in range(21)) + r.choice(".Oeu")
    h = "".join(r.choice(_B64) for _ in range(30)) + _B64[r.randrange(16) * 4]
    return f"$2y$10${salt}{h}"


def _dt(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(t)))


def _ts(y, mo, d, h=0, mi=0, s=0) -> int:
    return calendar.timegm((y, mo, d, h, mi, s))


def _workday_time(r: random.Random, t0: int, t1: int) -> int:
    """a random moment in [t0, t1) on a weekday between 08:00 and 17:30 local (UTC+1/+2 ~ 07:00-15:30 UTC)."""
    for _ in range(50):
        t = r.randint(t0, t1 - 1)
        tm = time.gmtime(t)
        if tm.tm_wday < 5 and 7 * 3600 <= tm.tm_hour * 3600 + tm.tm_min * 60 < 15 * 3600 + 1800:
            return t
    return t0 + 3 * 3600


# ------------------------------------------------------------------------------------------------ studentportal (pg)
# (code, title, ects, level, semester) level 1..3 = study year, semester 1 = Sep-Jan, 2 = Feb-Jul
_COURSES = [
    ("ICT-101", "Introduction to Programming", 5, 1, 1), ("ICT-114", "Networks and Routing", 5, 1, 1),
    ("ICT-121", "Databases", 5, 1, 2), ("ICT-133", "IT Service Management", 3, 1, 2),
    ("ICT-140", "Linux Administration", 5, 1, 2), ("ICT-152", "Security Basics", 3, 1, 1),
    ("ICT-105", "Computer Hardware and Operating Systems", 4, 1, 1), ("ICT-118", "Werkplekbeheer", 3, 1, 2),
    ("ICT-160", "Nederlands en Communicatie 1", 2, 1, 1), ("ICT-163", "Engels 1", 2, 1, 2),
    ("ICT-201", "Object-Oriented Programming", 5, 2, 1), ("ICT-212", "Switching and Wireless", 5, 2, 1),
    ("ICT-224", "Windows Server and Active Directory", 5, 2, 2), ("ICT-231", "Scripting with PowerShell and Bash", 4, 2, 1),
    ("ICT-243", "Network Security and Firewalls", 4, 2, 2), ("ICT-250", "Cloud Fundamentals (Azure)", 3, 2, 2),
    ("ICT-262", "Stage 1", 10, 2, 2), ("ICT-301", "Virtualisation and Storage", 5, 3, 1),
    ("ICT-315", "Monitoring and Incident Response", 4, 3, 1), ("ICT-322", "Projectmatig Werken", 3, 3, 1),
    ("ICT-338", "Afstudeerstage", 20, 3, 2), ("ICT-340", "Keuzedeel Ethical Hacking", 3, 3, 1),
]
_PORTAL_GOLIVE = _ts(2023, 7, 12, 2, 41, 8)  # bulk import of the old student list (cohorts 2020..2023)


def _students():
    """-> list of dicts sorted by id; ids have a few gaps (deleted accounts)."""
    r = _rng("studentportal", "students")
    sizes = {2020: 9, 2021: 47, 2022: 214, 2023: 268, 2024: 297, 2025: 318, 2026: 331}
    rows = []
    used_names = set()
    for cohort, n in sizes.items():
        no = r.randint(120, 380)
        feb = int(n * r.uniform(0.09, 0.15))  # february intake
        for k in range(n):
            no += r.choice((1, 1, 1, 1, 2, 2, 3, 5, 8))
            first, last = _person(r)
            while (first, last) in used_names and r.random() < 0.9:
                first, last = _person(r)
            used_names.add((first, last))
            if k >= n - feb:  # february intake of the same study year
                reg = _workday_time(r, _ts(cohort + 1, 1, 8), _ts(cohort + 1, 2, 6))
            else:
                reg = _workday_time(r, _ts(cohort, 5, 1) if r.random() < 0.6 else _ts(cohort, 3, 1), _ts(cohort, 9, 6))
            if reg > DUMP_T - 86400:  # february intake that has not happened yet at dump time
                continue
            # cohort 2020/2021 stragglers and 2022/2023 came in through the go-live import
            created = reg if reg > _PORTAL_GOLIVE else None
            rows.append({"no": f"s{cohort % 100:02d}{no:05d}", "first": first, "last": last, "cohort": cohort,
                         "reg": reg, "created": created, "hash": _bcrypt(r)})
    imported = sorted((x for x in rows if x["created"] is None), key=lambda x: x["no"])
    live = sorted((x for x in rows if x["created"] is not None), key=lambda x: x["created"])
    t = _PORTAL_GOLIVE
    for x in imported:
        t += r.choice((0, 0, 1))
        x["created"] = t
    out, nid = [], 0
    for x in imported + live:
        nid += 1
        if x["created"] > _PORTAL_GOLIVE + 60 and r.random() < 0.018:
            nid += 1  # an account deleted again (double registration)
        x["id"] = nid
        x["email"] = f"{x['no']}@student.{DOMAIN}"
        out.append(x)
    return out, nid


def _enrollments(students):
    r = _rng("studentportal", "enrollments")
    cid = {c[0]: i + 1 for i, c in enumerate(_COURSES)}
    rows = []
    for s in students:
        c0 = s["cohort"]
        late = s["reg"] >= _ts(c0 + 1, 1, 1)  # february intake starts with the semester-2 courses
        drop_after = r.choices((1, 2, 3, 9), (14, 6, 3, 77))[0]  # study year after which the student left
        for level in (1, 2, 3):
            year = c0 + level - 1 + (1 if late and level > 1 else 0)
            if level > drop_after:
                break
            for code, _title, _ects, lv, sem in _COURSES:
                if lv != level:
                    continue
                if code == "ICT-340" and r.random() < 0.55:  # elective
                    continue
                if late and level == 1 and sem == 1:
                    syear = year + 1  # takes the semester-1 courses in the next year
                else:
                    syear = year
                start = _ts(syear, 9, 2) if sem == 1 else _ts(syear + 1, 1, 27)
                if start - 10 * 86400 > DUMP_T:
                    continue
                t = _workday_time(r, start - 12 * 86400, min(start + 9 * 86400, DUMP_T - 3600))
                if s["created"] > _PORTAL_GOLIVE + 60:  # registered in the portal itself
                    t = max(t, s["created"] + r.randint(900, 6 * 86400))
                if t > DUMP_T - 600:
                    continue
                end = start + (150 if sem == 1 else 160) * 86400
                if end > DUMP_T or r.random() < 0.035:
                    grade = None
                else:
                    g = r.gauss(6.7, 1.15) + (0.4 if code in ("ICT-262", "ICT-338") else 0)
                    grade = min(10.0, max(1.0, round(g * 2) / 2 if r.random() < 0.3 else round(g, 1)))
                # rows of imported students were migrated at go-live (ids in import order, original dates kept)
                order = (_PORTAL_GOLIVE, s["id"], t) if t < _PORTAL_GOLIVE else (t, s["id"], t)
                rows.append((order, s["id"], cid[code], t, grade))
    rows.sort()
    return [(i + 1, sid, c, t, g) for i, (_o, sid, c, t, g) in enumerate(rows)]


def _accounts():
    r = _rng("studentportal", "accounts")
    acc = [(1, "admin", "$2y$10$Q8m1eN0vYk3rTqv7cZr7reXo0b2Yg1pD4xHn6sLkW9uJvA3fT5c2e", "admin"),
           (2, "backup_svc", "$2y$10$Zp4hL9wQe2rTy6uI8oP0aeKj3hG5fD7sA1zX9cV2bN4mQ6wE8rT0y", "service")]
    seen = {"admin", "backup_svc"}
    roles = ["docent"] * 23 + ["staff"] * 6 + ["admin"]
    for role in roles:
        first, last = _person(r, 0.62)
        base = "".join(ch for ch in (first[0] + "." + last.replace(" ", "")).lower().translate(
            str.maketrans("ëïöüéèçşğıİ", "eioueecsgii")) if ch.isalnum() or ch == ".")
        u, k = base, 1
        while u in seen:
            k += 1
            u = f"{base}{k}"
        seen.add(u)
        acc.append((len(acc) + 1, u, _bcrypt(r), role))
    return acc


_PG = "15.14 (Debian 15.14-0+deb12u1)"


def _tab(cols):
    return "\t".join("\\N" if c is None else str(c).replace("\\", "\\\\").replace("\t", "\\t") for c in cols)


@functools.lru_cache(maxsize=1)
def studentportal_dump() -> bytes:
    students, last_sid = _students()
    enr = _enrollments(students)
    acc = _accounts()
    kr = _rng("studentportal", "restrict")
    key = "".join(kr.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(63))
    o = ["--\n-- PostgreSQL database dump\n--\n\n", f"\\restrict {key}\n\n",
         f"-- Dumped from database version {_PG}\n-- Dumped by pg_dump version {_PG}\n\n",
         "SET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\n"
         "SET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n"
         "SELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\n"
         "SET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n"
         "SET default_tablespace = '';\n\nSET default_table_access_method = heap;\n\n"]
    tables = {
        "accounts": ["    id integer NOT NULL", "    username character varying(64) NOT NULL",
                     "    pw_hash character(60) NOT NULL",
                     "    role character varying(16) DEFAULT 'student'::character varying NOT NULL"],
        "courses": ["    id integer NOT NULL", "    code character varying(16) NOT NULL",
                    "    title character varying(128) NOT NULL", "    ects smallint DEFAULT 5 NOT NULL"],
        "enrollments": ["    id integer NOT NULL", "    student_id integer NOT NULL", "    course_id integer NOT NULL",
                        "    enrolled_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL",
                        "    grade numeric(3,1)"],
        "students": ["    id integer NOT NULL", "    student_no character varying(16) NOT NULL",
                     "    first_name character varying(64) NOT NULL", "    last_name character varying(64) NOT NULL",
                     "    email character varying(128) NOT NULL", "    pw_hash character(60) NOT NULL",
                     "    cohort smallint NOT NULL",
                     "    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL"],
    }
    hdr = lambda name, typ: f"--\n-- Name: {name}; Type: {typ}; Schema: public; Owner: portal\n--\n\n"
    for t, cols in tables.items():
        o.append(hdr(t, "TABLE") + f"CREATE TABLE public.{t} (\n" + ",\n".join(cols) + "\n);\n\n\n"
                 + f"ALTER TABLE public.{t} OWNER TO portal;\n\n")
        o.append(hdr(f"{t}_id_seq", "SEQUENCE") + f"CREATE SEQUENCE public.{t}_id_seq\n    AS integer\n"
                 "    START WITH 1\n    INCREMENT BY 1\n    NO MINVALUE\n    NO MAXVALUE\n    CACHE 1;\n\n\n"
                 + f"ALTER TABLE public.{t}_id_seq OWNER TO portal;\n\n")
        o.append(hdr(f"{t}_id_seq", "SEQUENCE OWNED BY")
                 + f"ALTER SEQUENCE public.{t}_id_seq OWNED BY public.{t}.id;\n\n\n")
    for t in tables:
        o.append(hdr(f"{t} id", "DEFAULT")
                 + f"ALTER TABLE ONLY public.{t} ALTER COLUMN id SET DEFAULT nextval('public.{t}_id_seq'::regclass);\n\n\n")
    data = {
        "accounts": ("id, username, pw_hash, role", acc),
        "courses": ("id, code, title, ects", [(i + 1, c[0], c[1], c[2]) for i, c in enumerate(_COURSES)]),
        "enrollments": ("id, student_id, course_id, enrolled_at, grade",
                        [(i, s, c, _dt(t), None if g is None else f"{g:.1f}") for i, s, c, t, g in enr]),
        "students": ("id, student_no, first_name, last_name, email, pw_hash, cohort, created_at",
                     [(x["id"], x["no"], x["first"], x["last"], x["email"], x["hash"], x["cohort"], _dt(x["created"]))
                      for x in students]),
    }
    for t, (cols, rows) in data.items():
        o.append(f"--\n-- Data for Name: {t}; Type: TABLE DATA; Schema: public; Owner: portal\n--\n\n"
                 f"COPY public.{t} ({cols}) FROM stdin;\n" + "".join(_tab(x) + "\n" for x in rows) + "\\.\n\n\n")
    seqv = {"accounts": len(acc), "courses": len(_COURSES), "enrollments": len(enr), "students": last_sid}
    for t, v in seqv.items():
        o.append(hdr(f"{t}_id_seq", "SEQUENCE SET") + f"SELECT pg_catalog.setval('public.{t}_id_seq', {v}, true);\n\n\n")
    cons = [("accounts", "accounts_pkey", "PRIMARY KEY (id)"), ("accounts", "accounts_username_key", "UNIQUE (username)"),
            ("courses", "courses_code_key", "UNIQUE (code)"), ("courses", "courses_pkey", "PRIMARY KEY (id)"),
            ("enrollments", "enrollments_pkey", "PRIMARY KEY (id)"),
            ("enrollments", "enrollments_student_id_course_id_key", "UNIQUE (student_id, course_id)"),
            ("students", "students_email_key", "UNIQUE (email)"), ("students", "students_pkey", "PRIMARY KEY (id)"),
            ("students", "students_student_no_key", "UNIQUE (student_no)")]
    for t, n, d in cons:
        o.append(hdr(f"{t} {n}", "CONSTRAINT") + f"ALTER TABLE ONLY public.{t}\n    ADD CONSTRAINT {n} {d};\n\n\n")
    o.append(hdr("enrollments_course_id_idx", "INDEX")
             + "CREATE INDEX enrollments_course_id_idx ON public.enrollments USING btree (course_id);\n\n\n")
    for n, d in (("enrollments_course_id_fkey", "FOREIGN KEY (course_id) REFERENCES public.courses(id)"),
                 ("enrollments_student_id_fkey",
                  "FOREIGN KEY (student_id) REFERENCES public.students(id) ON DELETE CASCADE")):
        o.append(hdr(f"enrollments {n}", "FK CONSTRAINT") + f"ALTER TABLE ONLY public.enrollments\n    ADD CONSTRAINT {n} {d};\n\n\n")
    o.append(f"--\n-- PostgreSQL database dump complete\n--\n\n\\unrestrict {key}\n\n")
    return "".join(o).encode("utf-8")


# ------------------------------------------------------------------------------------------------ www01 uploads
OLD_RE = re.compile(r"^(product|banner|img|IMG|catalogus|factuur-voorbeeld|hero|thumb)-(\d+)(?:-(\d+)x(\d+))?\.(jpg|png|webp|pdf)$")
_MAANDEN = "januari februari maart april mei juni juli augustus september oktober november december".split()
_ANY = tuple(range(1, 13))
_EVENTS = {"open-dag": (1, 2, 3, 11), "informatieavond": (1, 2, 3, 4, 5, 6, 9, 10, 11), "diploma-uitreiking": (6, 7),
           "kick-off-schooljaar": (8, 9), "introweek": (8, 9), "gastles": (2, 3, 4, 5, 10, 11, 12),
           "bedrijfsbezoek": (3, 4, 5, 10, 11), "hackathon": (4, 11), "studiedag": (1, 3, 6, 10),
           "praktijklokaal": _ANY, "netwerklab": _ANY, "serverruimte": _ANY, "kantine": _ANY, "entree": _ANY,
           "examentraining": (1, 5, 6), "beroepenmarkt": (2, 10), "stagemarkt": (2, 10, 11), "teamuitje": (6, 7, 12),
           "workshop-ethical-hacking": (3, 10, 11), "lan-party": (4, 12), "kerstborrel": (12,), "verbouwing": (7, 8),
           "nieuwe-laptops": (8, 9), "excursie-datacenter": (3, 5, 10), "sinterklaas": (12,), "zomerschool": (7,)}
_SUBJ = ["netwerkbeheer", "linux-beheer", "python-basis", "sql-en-databases", "itil-4-foundation", "security-awareness",
         "azure-fundamentals", "ccna-1", "ccna-2", "windows-server-2022", "powershell", "projectmatig-werken",
         "excel-gevorderd", "servicedesk-medewerker", "werkplekbeheer", "cloud-basis"]
_ITEMS = ["cursusboek", "studiepakket", "werkboek", "examenbundel", "e-learning", "reader", "lesmateriaal"]
_MERCH = ["hoodie-navy", "hoodie-grijs", "mok-logo", "notitieboek-a5", "lanyard", "rugzak-zwart", "usb-stick-32gb"]
_THEMA = ["open-dag", "inschrijving-open", "deeltijd", "najaar", "voorjaar", "zomercursus", "bijscholing",
          "avondopleiding", "bedrijfstrainingen", "nieuwe-opleiding", "ict-beheer", "cybersecurity"]
_DOCS = ["studiegids-{sy}-{sy1}", "lesrooster-blok-{b}-{sy}-{sy1}", "brochure-deeltijd-{y}", "brochure-bedrijfstrainingen-{y}",
         "examenreglement-{sy}-{sy1}", "inschrijfformulier-{y}", "nieuwsbrief-{mnd}-{y}", "nieuwsbrief-{mnd}-{y}",
         "nieuwsbrief-{mnd}-{y}", "jaarverslag-{y0}", "privacyverklaring", "cursusaanbod-{seizoen}-{y}",
         "handleiding-studentportaal", "klachtenregeling", "aanmeldformulier-bedrijfstraining", "stagehandboek-{sy}-{sy1}",
         "boekenlijst-{sy}-{sy1}", "oer-{sub}-{sy}-{sy1}", "jaarplanning-{sy}-{sy1}", "toetsrooster-periode-{b}-{sy}",
         "presentatie-{ev}-{y}", "notulen-mr-{d}-{mnd}-{y}", "flyer-{thema}-{y}", "opdracht-{sub}-week-{w}",
         "beoordelingsformulier-{sub}", "handleiding-{tool}", "werkinstructie-{tool}", "lesbrief-{sub}-{w}",
         "factsheet-{thema}", "vacature-docent-{sub}", "algemene-voorwaarden-cursussen-{y}", "prijslijst-bedrijfstrainingen-{y}",
         "aanmeldformulier-{thema}", "certificaat-{sub}", "rooster-{thema}-{seizoen}-{y}"]
_TOOLS = ["eduroam", "teams", "outlook-op-telefoon", "wachtwoord-resetten", "vpn", "printen", "mfa-instellen",
          "moodle", "office-365-installeren", "laptopregeling", "packet-tracer", "virtualbox", "studentenpas"]


def _local(t: int) -> time.struct_time:
    """Europe/Amsterdam wall clock (phones name files in local time)."""
    y = time.gmtime(t).tm_year
    last_sun = lambda mo: max(d for d in range(25, 32) if time.gmtime(_ts(y, mo, d)).tm_wday == 6)
    dst = _ts(y, 3, last_sun(3), 1) <= t < _ts(y, 10, last_sun(10), 1)
    return time.gmtime(t + (7200 if dst else 3600))


def _taken(r: random.Random, t: int, max_days: float) -> time.struct_time:
    """when a photo/screenshot was made: shortly before the upload, in the daytime."""
    for _ in range(30):
        tt = t - int(r.uniform(60, max_days * 86400))
        lt = _local(tt)
        if 8 <= lt.tm_hour < 22:
            return lt
    return _local(t - 300)


def _uniqid(r: random.Random, t: int) -> str:
    return f"{t - r.randint(1, 40):08x}{r.randrange(0x100000):05x}"


def _stem(r: random.Random, ext: str, t: int, thumbs: bool) -> str:
    y, mo = time.gmtime(t).tm_year, time.gmtime(t).tm_mon
    pick = lambda opts: r.choices([o[0] for o in opts], [o[1] for o in opts])[0]
    if ext == "jpg":
        kind = pick([("iphone", 18), ("samsung", 10), ("pixel", 5), ("camera", 14), ("event", 25), ("product", 18),
                     ("portret", 5), ("whatsapp", 3), ("uniq", 2)] if thumbs else
                    [("whatsapp", 28), ("uniq", 26), ("iphone", 16), ("samsung", 8), ("event", 14), ("product", 8)])
    elif ext == "png":
        kind = pick([("schermafbeelding", 28), ("screenshot", 18), ("logo", 12), ("infographic", 10),
                     ("banner", 14), ("afbeelding", 10), ("uniq", 8)])
    elif ext == "webp":
        kind = pick([("product", 38), ("banner", 30), ("event", 20), ("uniq", 12)])
    else:
        kind = pick([("doc", 72), ("scan", 14), ("productblad", 14)])
    if kind == "iphone":
        return f"IMG_{r.randint(1000, 9999)}"
    if kind == "samsung":
        lt = _taken(r, t, 20)
        return time.strftime("%Y%m%d_%H%M%S", lt) if r.random() < 0.6 else time.strftime("IMG_%Y%m%d_%H%M%S", lt)
    if kind == "pixel":
        return time.strftime("PXL_%Y%m%d_%H%M%S", _taken(r, t, 20)) + f"{r.randint(0, 999):03d}"
    if kind == "camera":
        return r.choice(("DSC_{:04d}", "DSC{:05d}", "_DSC{:04d}", "DSCF{:04d}", "_MG_{:04d}", "P{:07d}")).format(
            r.randint(1, 9999) if r.random() < 0.9 else r.randint(1, 99999))
    if kind == "whatsapp":
        return time.strftime("WhatsApp-Image-%Y-%m-%d-at-%H.%M.%S", _taken(r, t, 6))
    if kind == "uniq":
        return _uniqid(r, t)
    if kind == "schermafbeelding":
        return time.strftime("Schermafbeelding-%Y-%m-%d-om-%H.%M.%S", _taken(r, t, 2))
    if kind == "screenshot":
        return time.strftime("Screenshot-%Y-%m-%d-%H%M%S", _taken(r, t, 2))
    if kind == "afbeelding":
        return "afbeelding"
    if kind == "event":
        ev = r.choice([e for e, ms in _EVENTS.items() if mo in ms])
        form = r.random()
        if form < 0.4:
            return f"{ev}-{y}-{r.randint(1, 40):02d}" if r.random() < 0.5 else f"{ev}-{y}-{r.randint(1, 40)}"
        if form < 0.7:
            return f"{ev}-{_MAANDEN[mo - 1]}-{y}"
        return ev
    if kind == "product":
        if r.random() < 0.2:
            return r.choice(_MERCH) + r.choice(("", "", "-voorkant", "-achterkant"))
        return f"{r.choice(_ITEMS)}-{r.choice(_SUBJ)}" + r.choice(("", "", "", "-2e-druk", "-3e-druk", f"-{y}",
                                                                     "-cover", "-inhoud"))
    if kind == "portret":
        first, last = _person(r, 0.6)
        slug = f"{first}-{last}".lower().replace(" ", "-")
        slug = slug.translate(str.maketrans("ëïöüéèçşğıİ", "eioueecsgii"))
        return f"{r.choice(('docent', 'portret', 'team'))}-{slug}"
    if kind == "logo":
        return r.choice(("logo-hbx", "logo-hbx-wit", "logo-hbx-liggend", "favicon-hbx", "logo-erkend-leerbedrijf",
                         "logo-crebo", "logo-nrto-keurmerk", "partner-logos"))
    if kind == "infographic":
        return r.choice(("infographic", "stappenplan", "lesrooster", "plattegrond", "tijdlijn")) + "-" + r.choice(
            ("aanmelden", "opleidingen", "begane-grond", "eerste-verdieping", str(y), "stage", "examens"))
    if kind == "banner":
        return f"{r.choice(('banner', 'header', 'slider'))}-{r.choice(_THEMA)}" + r.choice(("", f"-{y}", "-mobiel"))
    if kind == "scan":
        lt = _taken(r, t, 3)
        return time.strftime("Scan_%Y%m%d_%H%M%S", lt) if r.random() < 0.5 else time.strftime("scan-%Y%m%d", lt)
    if kind == "productblad":
        return f"inhoudsopgave-{r.choice(_ITEMS)}-{r.choice(_SUBJ)}"
    sy = y if mo >= 6 else y - 1  # school year starting in that summer
    return r.choice(_DOCS).format(y=y, sy=sy, sy1=sy + 1, y0=y - 1, b=r.randint(1, 4), mnd=_MAANDEN[mo - 1],
                                  seizoen="najaar" if mo >= 6 else "voorjaar", sub=r.choice(_SUBJ),
                                  ev=r.choice([e for e, ms in _EVENTS.items() if mo in ms and ms != _ANY]),
                                  d=r.randint(1, 28), thema=r.choice(_THEMA), w=r.randint(1, 10), tool=r.choice(_TOOLS))


def rename_upload_dir(children: list, dirpath: str) -> list:
    """Rename the generated names in one uploads/YYYY/MM children list in place -> [(old, new), ...].
    Thumbnails become -150x150 / -300x200 / -768x512 with plausible sizes; the image itself takes what they gave up,
    so the byte total and mtime of every image group stay. Names that are not generated ones are left alone."""
    groups = {}
    for c in children:
        m = OLD_RE.match(c[A_NAME])
        if not m or c[A_TYPE] != T_FILE:
            continue
        key = (m.group(1), m.group(2), m.group(5))
        g = groups.setdefault(key, {"orig": None, "thumbs": {}})
        if m.group(3):
            g["thumbs"][int(m.group(3))] = c
        else:
            g["orig"] = c
    used = {c[A_NAME] for c in children if not OLD_RE.match(c[A_NAME])}
    out = []
    for key in sorted(groups, key=lambda k: (groups[k]["orig"][A_CTIME] if groups[k]["orig"] else 0, k)):
        g = groups[key]
        base, num, ext = key
        if g["orig"] is None:
            continue
        r = _rng(dirpath, f"{base}-{num}.{ext}")
        stem = _stem(r, ext, g["orig"][A_CTIME], bool(g["thumbs"]))
        names = lambda s: [f"{s}.{ext}"] + [f"{s}-{w}x{150 if w == 150 else w * 2 // 3}.{ext}" for w in sorted(g["thumbs"])]
        cand, k = stem, 0
        while any(n in used for n in names(cand)):
            k += 1
            cand = f"{stem}-{k}"
        for n in names(cand):
            used.add(n)
            assert not OLD_RE.match(n), n
        total = g["orig"][A_SIZE] + sum(c[A_SIZE] for c in g["thumbs"].values())
        tsz = {150: r.randint(4_800, 14_500), 300: r.randint(11_000, 32_000), 768: r.randint(52_000, 148_000)}
        for w, c in sorted(g["thumbs"].items()):
            new = f"{cand}-{w}x{150 if w == 150 else w * 2 // 3}.{ext}"
            out.append((c[A_NAME], new))
            c[A_NAME] = new
            c[A_SIZE] = tsz.get(w, c[A_SIZE])
        out.append((g["orig"][A_NAME], f"{cand}.{ext}"))
        g["orig"][A_NAME] = f"{cand}.{ext}"
        g["orig"][A_SIZE] = total - sum(c[A_SIZE] for c in g["thumbs"].values())
    return out


def _node(tree, path):
    n = tree
    for p in [x for x in path.split("/") if x]:
        if n[A_TYPE] != T_DIR or not isinstance(n[A_CONTENTS], list):
            return None
        n = next((c for c in n[A_CONTENTS] if c[A_NAME] == p), None)
        if n is None:
            return None
    return n


def rewrite_tree(tree, dump_in_honeyfs=True) -> dict:
    """apply everything to a loaded pickle tree -> {"dump": bytes|None (new contents if changed), "renamed": n}.
    dump_in_honeyfs: the dump's bytes live in honeyfs/root/backup-db.sql (Cowrie reads them from there), so the node
    keeps no copy (1 MB less in every session's pickle copy); else they go into the node like _bait_set does."""
    res = {"dump": None, "renamed": 0, "dirs": 0}
    up = _node(tree, UPLOADS)
    if up is not None:
        for y in sorted(up[A_CONTENTS], key=lambda c: c[A_NAME]):
            if y[A_TYPE] != T_DIR:
                continue
            for m in sorted(y[A_CONTENTS], key=lambda c: c[A_NAME]):
                if m[A_TYPE] == T_DIR:
                    ch = rename_upload_dir(m[A_CONTENTS], f"{UPLOADS}/{y[A_NAME]}/{m[A_NAME]}")
                    res["renamed"] += len(ch)
                    res["dirs"] += bool(ch)
    dn = _node(tree, DUMP_PATH)
    if dn is not None:
        data = studentportal_dump()
        want = None if dump_in_honeyfs else data
        if dn[A_SIZE] != len(data) or dn[A_CONTENTS] != want or dn[A_REALFILE] is not None:
            res["dump"] = data
        dn[A_CONTENTS], dn[A_SIZE], dn[A_REALFILE] = want, len(data), None
    return res


def _backup(path):
    b = path + ".bak-r15data"
    if os.path.exists(path) and not os.path.exists(b):
        with open(path, "rb") as f, open(b + ".tmp", "wb") as g:
            g.write(f.read())
        st = os.stat(path)
        os.chmod(b + ".tmp", st.st_mode & 0o7777)
        os.utime(b + ".tmp", (st.st_atime, st.st_mtime))
        os.replace(b + ".tmp", b)


def _write_like(path, data: bytes, keep_mtime=True):
    st = os.stat(path) if os.path.exists(path) else None
    tmp = path + ".r15tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    if st:
        os.chmod(tmp, st.st_mode & 0o7777)
        if keep_mtime:
            os.utime(tmp, (st.st_atime, st.st_mtime))
    os.replace(tmp, path)


def fix_persist(root: str, data: bytes, old: bytes | None) -> list:
    """persist.py keeps a returning visitor's /root subtree for 24 h (var/lib/cowrie/hh-persist/<ip hash>.json). An
    entry for /root/backup-db.sql saved before r15 carries the old size ("s") next to the honeyfs path ("r") or the old
    bytes ("x"): give it the new size/bytes, so ls and cat agree for those visitors too. -> files changed"""
    import base64
    import json
    d = os.path.join(root, "var/lib/cowrie/hh-persist")
    hf = os.path.join(root, "honeyfs") + DUMP_PATH
    out = []
    if not os.path.isdir(d):
        return out

    def walk(node, path):
        hit = 0
        here = f"{path}/{node.get('n', '')}" if path is not None else ""
        if node.get("k"):
            for k in node["k"]:
                hit += walk(k, here)
        if here.endswith(DUMP_PATH) or node.get("r") == hf:
            if "x" in node and old is not None and base64.b64decode(node["x"]) == old:
                node["x"], node["s"] = base64.b64encode(data).decode(), len(data)
                hit += 1
            elif "r" in node and node.get("r") == hf and node.get("s") != len(data):
                node["s"] = len(data)
                hit += 1
        return hit

    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json"):
            continue
        fp = os.path.join(d, fn)
        try:
            with open(fp, encoding="utf-8") as f:
                st = json.load(f)
        except (OSError, ValueError):
            continue
        hits = 0
        roots = st.get("roots") if isinstance(st, dict) else None
        for rp, tree in (roots.items() if isinstance(roots, dict) else []):
            if isinstance(tree, dict):
                hits += walk(tree, rp.rsplit("/", 1)[0] if "/" in rp else None)
        if hits:
            _backup(fp)
            _write_like(fp, json.dumps(st).encode())
            out.append(fp)
    return out


def main(argv):
    import pickle
    import sys
    if len(argv) != 2:
        sys.exit("usage: r15_sampledata.py <cowrie dir>")
    root = os.path.abspath(argv[1])
    pk = os.path.join(root, "var/custom-fs.pickle")
    if os.geteuid() == 0:  # never unpickle as root: become the pickle's owner (cowrie) first
        st = os.stat(pk)
        if st.st_uid == 0:
            sys.exit("r15_sampledata: the pickle is owned by root, refusing")
        os.setgroups([])
        os.setgid(st.st_gid)
        os.setuid(st.st_uid)
    with open(pk, "rb") as f:  # Cowrie's own fs image, loaded only as its owner (= what Cowrie itself trusts)
        tree = pickle.load(f)
    hf = os.path.join(root, "honeyfs") + DUMP_PATH
    res = rewrite_tree(tree, os.path.exists(hf))
    changed = []
    if res["dump"] is not None or (os.path.exists(hf) and open(hf, "rb").read() != studentportal_dump()):
        data = studentportal_dump()
        if os.path.exists(hf) and open(hf, "rb").read() != data:
            _backup(hf)
            _write_like(hf, data)
            changed.append(hf)
    old = None
    if os.path.exists(hf + ".bak-r15data"):
        with open(hf + ".bak-r15data", "rb") as f:
            old = f.read()
    changed += fix_persist(root, studentportal_dump(), old)
    if res["renamed"] or res["dump"] is not None:
        _backup(pk)
        _write_like(pk, pickle.dumps(tree), keep_mtime=False)
        changed.append(pk)
    print(f"r15_sampledata: {res['renamed']} upload files renamed in {res['dirs']} dirs, dump "
          f"{'rewritten' if res['dump'] is not None else 'already current'} ({len(studentportal_dump())} bytes); "
          f"files written: {', '.join(changed) or 'none'}")


if __name__ == "__main__":
    import sys
    main(sys.argv)
