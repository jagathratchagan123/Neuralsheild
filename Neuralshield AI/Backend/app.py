
from flask import Flask, request, jsonify, session
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from datetime import datetime
import json
import re
import os
import hashlib
import math
import socket
import ipaddress
import urllib.request
import urllib.error

from analyzer import analyze_threat, analyze_network_logs

from database import (
    get_connection,
    initialize_database,
    create_user,
    get_user_by_email
)


# =====================================================
# 1. APPLICATION CONFIGURATION
# =====================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "NEURALSHIELD_SECRET",
    "neuralshield-local-development-key"
)

# Maximum uploaded network log file size: 2 MB
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

CORS(
    app,
    supports_credentials=True,
    origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        r"^http://(localhost|127\.0\.0\.1)(:\d+)?$"
    ]
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)


# =====================================================
# 2. DATABASE INITIALIZATION
# =====================================================

def prepare_database():

    initialize_database()

    connection = get_connection()

    columns = [
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(analyses)"
        ).fetchall()
    ]

    if "user_id" not in columns:
        connection.execute(
            "ALTER TABLE analyses ADD COLUMN user_id INTEGER"
        )

    connection.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            analysis_id INTEGER,
            actual_result TEXT NOT NULL,
            comment TEXT,
            created_at TEXT NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS forensic_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            detected_type TEXT NOT NULL,
            entropy REAL NOT NULL,
            risk TEXT NOT NULL,
            findings TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS asset_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            target TEXT NOT NULL,
            resolved_ip TEXT NOT NULL,
            open_ports TEXT NOT NULL,
            risk TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


prepare_database()


# =====================================================
# 3. AUTHENTICATION HELPER
# =====================================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("user_id"):
            return jsonify({
                "success": False,
                "message": "Please log in first."
            }), 401

        return function(*args, **kwargs)

    return wrapper


def get_current_user_id():

    return session.get("user_id")


# =====================================================
# 4. HOME AND HEALTH CHECK
# =====================================================

@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "message": "NeuralShield AI backend is running."
    })


@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "status": "online",
        "message": "NeuralShield AI API online",
        "database": "connected",
        "ai_agent": "ready",
        "ai_mode": "openai" if os.environ.get("OPENAI_API_KEY") else "built-in knowledge mode",
        "new_modules": ["threat intelligence demo", "digital forensics", "local attack surface assessment"],
        "network_analyzer": "ready"
    })


# =====================================================
# 5. USER REGISTRATION
# =====================================================

@app.route("/register", methods=["POST"])
def register():

    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if not username or not email or not password:
        return jsonify({
            "success": False,
            "message": "Please fill in all fields."
        }), 400

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({
            "success": False,
            "message": "Enter a valid email address."
        }), 400

    if len(password) < 8:
        return jsonify({
            "success": False,
            "message": "Password must contain at least 8 characters."
        }), 400

    password_hash = generate_password_hash(password)

    created = create_user(
        username,
        email,
        password_hash
    )

    if not created:
        return jsonify({
            "success": False,
            "already_exists": True,
            "message": "This email is already registered."
        }), 409

    return jsonify({
        "success": True,
        "message": "Registration successful. You can now log in."
    }), 201


# =====================================================
# 6. USER LOGIN
# =====================================================

@app.route("/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    user = get_user_by_email(email)

    if not user or not check_password_hash(
        user["password_hash"], password
    ):
        return jsonify({
            "success": False,
            "message": "Invalid email or password."
        }), 401

    session.clear()

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["email"] = user["email"]

    return jsonify({
        "success": True,
        "message": "Login successful.",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"]
        }
    })


# =====================================================
# 7. USER LOGOUT
# =====================================================

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    return jsonify({
        "success": True,
        "message": "Logged out successfully."
    })


@app.route("/me", methods=["GET"])
@login_required
def current_user():

    return jsonify({
        "success": True,
        "user": {
            "id": session["user_id"],
            "username": session.get("username"),
            "email": session.get("email")
        }
    })


# =====================================================
# 8. SAVE ANALYSIS
# =====================================================

def save_analysis(content, module, result, user_id):

    connection = get_connection()

    cursor = connection.execute("""
        INSERT INTO analyses (
            user_id,
            content,
            module,
            risk,
            score,
            reasons,
            threat_types,
            indicators,
            recommendations,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        user_id,
        content,
        module,
        result.get("risk", "SAFE"),
        int(result.get(
            "risk_score",
            result.get("score", 0)
        )),
        json.dumps(result.get("reasons", [])),
        json.dumps(
            result.get(
                "threat_types",
                result.get("threat_categories", [])
            )
        ),
        json.dumps(result.get("indicators", [])),
        json.dumps(result.get("recommendations", [])),
        datetime.now().isoformat(timespec="seconds")
    ))

    analysis_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return analysis_id


# =====================================================
# 9. THREAT ANALYZER
# =====================================================

@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True) or {}

    content = str(data.get("text", "")).strip()
    module = str(data.get("module", "text")).strip().lower()

    allowed_modules = {
        "text",
        "whatsapp",
        "sms",
        "email",
        "url",
        "website",
        "file",
        "ip"
    }

    if not content:
        return jsonify({
            "success": False,
            "message": "Please enter content to analyze."
        }), 400

    if module not in allowed_modules:
        return jsonify({
            "success": False,
            "message": "Invalid analyzer module."
        }), 400

    result = analyze_threat(content, module)

    analysis_id = save_analysis(
        content,
        module,
        result,
        get_current_user_id()
    )

    result["success"] = True
    result["analysis_id"] = analysis_id

    return jsonify(result)


# =====================================================
# 9A. NETWORK SECURITY MONITOR
# =====================================================

@app.route("/network-analyze", methods=["POST"])
def network_analyze():

    uploaded_file = request.files.get("file")

    if not uploaded_file:
        return jsonify({
            "success": False,
            "message": "Please upload a network log file."
        }), 400

    filename = uploaded_file.filename or ""

    extension = os.path.splitext(filename)[1].lower()

    if extension not in {".log", ".txt"}:
        return jsonify({
            "success": False,
            "message": "Only .log and .txt files are supported."
        }), 400

    file_content = uploaded_file.read()

    if not file_content:
        return jsonify({
            "success": False,
            "message": "The uploaded file is empty."
        }), 400

    try:

        log_text = file_content.decode(
            "utf-8",
            errors="replace"
        )

        result = analyze_network_logs(log_text)

        result["filename"] = os.path.basename(filename)

        return jsonify(result)

    except ValueError as error:

        return jsonify({
            "success": False,
            "message": str(error)
        }), 400

    except Exception:

        app.logger.exception(
            "Network analysis failed"
        )

        return jsonify({
            "success": False,
            "message": "Network log analysis failed. Please try again."
        }), 500


# =====================================================
# 10. GET USER HISTORY
# =====================================================

def get_user_history(user_id):

    connection = get_connection()

    rows = connection.execute("""
        SELECT *
        FROM analyses
        WHERE user_id IS ?
        ORDER BY id DESC
        LIMIT 500
    """, (user_id,)).fetchall()

    connection.close()

    history = []

    for row in rows:

        item = dict(row)

        for field in [
            "reasons",
            "threat_types",
            "indicators",
            "recommendations"
        ]:

            try:
                item[field] = json.loads(
                    item[field] or "[]"
                )
            except (TypeError, json.JSONDecodeError):
                item[field] = []

        history.append(item)

    return history


@app.route("/history", methods=["GET"])
def history():

    records = get_user_history(
        get_current_user_id()
    )

    return jsonify({
        "success": True,
        "history": records,
        "total": len(records)
    })


# =====================================================
# 11. CLEAR HISTORY
# =====================================================

@app.route("/history", methods=["DELETE"])
def delete_history():

    connection = get_connection()

    connection.execute("""
        DELETE FROM analyses
        WHERE user_id IS ?
    """, (get_current_user_id(),))

    connection.commit()
    connection.close()

    return jsonify({
        "success": True,
        "message": "Analysis history has been cleared."
    })


# =====================================================
# 12. DASHBOARD STATISTICS
# =====================================================

@app.route("/stats", methods=["GET"])
def stats():

    user_id = get_current_user_id()

    connection = get_connection()

    counts = connection.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN UPPER(risk) = 'SAFE'
                THEN 1 ELSE 0 END) AS safe,
            SUM(CASE WHEN UPPER(risk) = 'SUSPICIOUS'
                THEN 1 ELSE 0 END) AS suspicious,
            SUM(CASE WHEN UPPER(risk) = 'HIGH RISK'
                THEN 1 ELSE 0 END) AS high_risk
        FROM analyses
        WHERE user_id IS ?
    """, (user_id,)).fetchone()

    category_rows = connection.execute("""
        SELECT module, COUNT(*) AS count
        FROM analyses
        WHERE user_id IS ?
        GROUP BY module
    """, (user_id,)).fetchall()

    daily_rows = connection.execute("""
        SELECT
            DATE(created_at) AS date,
            COUNT(*) AS total
        FROM analyses
        WHERE user_id IS ?
        AND DATE(created_at) >= DATE('now', '-6 days')
        GROUP BY DATE(created_at)
        ORDER BY date
    """, (user_id,)).fetchall()

    connection.close()

    total = counts["total"] or 0
    safe = counts["safe"] or 0
    suspicious = counts["suspicious"] or 0
    high_risk = counts["high_risk"] or 0

    categories = {
        row["module"]: row["count"]
        for row in category_rows
    }

    daily = [
        {
            "date": row["date"],
            "total": row["total"],
            "count": row["total"]
        }
        for row in daily_rows
    ]

    return jsonify({

        "success": True,

        "total": total,
        "total_analyses": total,

        "safe": safe,
        "suspicious": suspicious,
        "high_risk": high_risk,

        "threat_categories": categories,
        "category_counts": categories,

        "daily_scans": daily,
        "daily_statistics": daily
    })


# =====================================================
# 13. FEEDBACK COLLECTION
# =====================================================

@app.route("/feedback", methods=["POST"])
@login_required
def submit_feedback():

    data = request.get_json(silent=True) or {}

    analysis_id = data.get("analysis_id")

    actual_result = str(
        data.get("actual_result", "")
    ).strip().upper()

    comment = str(
        data.get("comment", "")
    ).strip()

    if not analysis_id or actual_result not in {
        "SAFE",
        "SUSPICIOUS",
        "HIGH RISK"
    }:

        return jsonify({
            "success": False,
            "message": "Provide a valid analysis and feedback result."
        }), 400

    connection = get_connection()

    analysis = connection.execute("""
        SELECT id
        FROM analyses
        WHERE id = ? AND user_id = ?
    """, (
        analysis_id,
        session["user_id"]
    )).fetchone()

    if not analysis:

        connection.close()

        return jsonify({
            "success": False,
            "message": "Analysis not found."
        }), 404

    connection.execute("""
        INSERT INTO feedback (
            user_id,
            analysis_id,
            actual_result,
            comment,
            created_at
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        session["user_id"],
        analysis_id,
        actual_result,
        comment,
        datetime.now().isoformat(timespec="seconds")
    ))

    connection.commit()
    connection.close()

    return jsonify({
        "success": True,
        "message": "Your feedback has been recorded."
    })


# =====================================================
# 14. NEURALSHIELD CONVERSATIONAL AI AGENT
# =====================================================

AI_INSTRUCTIONS = """
You are NeuralShield AI, a friendly and patient cybersecurity and computing tutor.
Answer the user's actual question, not only a fixed list of cybersecurity topics.
You can explain cybersecurity, networking, ethical hacking, operating systems,
programming, Python, databases, web development, project debugging and general
computer science. Use simple English, clear examples and step-by-step explanations
when helpful. If the user asks for exam preparation, provide a definition and
structured answer. Ask a short clarifying question only when necessary.
For cybersecurity, focus on lawful, defensive and educational guidance. Do not
provide instructions to break into real systems, steal credentials, deploy malware,
or evade detection. If the user asks about the latest facts, be honest if you cannot
verify current information. Do not claim that a simulated project feature is live.
"""

def _offline_ai_reply(message, history=None, context_result=None):
    """Useful built-in answer mode when no external AI API key is configured."""
    q = message.lower().strip()
    scan_context_terms = ("this scan", "latest scan", "this result", "analysis result",
                          "selected message", "what does this result", "explain my scan")
    if not any(term in q for term in scan_context_terms):
        context_result = None
    topics = [
        (("phishing", "fake email", "fake message"), "Phishing",
         "Phishing is a social-engineering attack where someone pretends to be a trusted person or company to trick you into sharing information or clicking a harmful link.",
         "Example: a fake bank message asks you to verify your account through an unknown link.",
         "Check the sender and full website address, do not share OTPs or passwords, and verify through the organisation's official app or website."),
        (("malware", "computer virus", "virus"), "Malware",
         "Malware means malicious software. It is designed to harm a device, steal information, spy on activity or interrupt normal operations.",
         "Common types include viruses, worms, trojans, ransomware, spyware and adware.",
         "Avoid unknown downloads, update your system and use trusted security software."),
        (("ransomware",), "Ransomware",
         "Ransomware is malware that locks or encrypts files and demands payment to restore access.",
         "A victim may suddenly see a message demanding money to unlock documents.",
         "Keep offline or protected backups, update software and never open unexpected attachments."),
        (("firewall",), "Firewall",
         "A firewall monitors network traffic and applies rules to allow or block connections.",
         "Think of it as a security gate between your device or network and other networks.",
         "Use the built-in firewall, keep it enabled and allow only services that are actually needed."),
        (("tcp", "udp"), "TCP and UDP",
         "TCP is connection-oriented and checks that data is delivered in order. UDP sends data without the same delivery guarantees, so it is usually lighter and faster.",
         "TCP is common for web pages and file transfers; UDP is common for voice, video and many games.",
         "Remember: TCP prioritises reliable delivery; UDP prioritises low-overhead communication."),
        (("osi", "osi model"), "OSI Model",
         "The OSI model describes networking in seven layers: Physical, Data Link, Network, Transport, Session, Presentation and Application.",
         "For example, IP works at the Network layer and TCP works at the Transport layer.",
         "Study the layers from 1 to 7 and learn one protocol or device example for each."),
        (("dns", "domain name system"), "DNS",
         "DNS means Domain Name System. It translates human-readable domain names into IP addresses that computers use to communicate.",
         "When you enter a website name, DNS helps your device find the server's address.",
         "Use trusted DNS resolvers and be careful with lookalike domain names."),
        (("dhcp",), "DHCP",
         "DHCP automatically provides devices with network settings such as an IP address, subnet mask, gateway and DNS server.",
         "It saves users from manually configuring an IP address on every device.",
         "Remember: DHCP assigns network configuration automatically."),
        (("https", "http"), "HTTP and HTTPS",
         "HTTP is a protocol used to transfer web content. HTTPS uses TLS to protect the connection between the browser and website.",
         "HTTPS helps protect data while it travels, but it does not prove that a website itself is trustworthy.",
         "Check the exact domain name as well as the connection security."),
        (("vpn",), "VPN",
         "A Virtual Private Network creates an encrypted connection between your device and a VPN server.",
         "It can protect traffic on untrusted networks, but it does not make every website safe or make you completely anonymous.",
         "Choose a reputable provider and still use safe browsing practices."),
        (("encryption", "decrypt"), "Encryption",
         "Encryption converts readable information into ciphertext using a key. The correct key is needed to decrypt it.",
         "It is like placing a message inside a locked box that only someone with the right key can open.",
         "Use modern, trusted encryption rather than designing your own algorithm."),
        (("hash", "sha256", "sha-256"), "Hashing",
         "Hashing converts data into a fixed-length digest. SHA-256 produces a 256-bit hash.",
         "A file's SHA-256 hash can help identify whether two files are exactly the same.",
         "Hashing is one-way in normal use and is not the same as encryption."),
        (("mfa", "multi factor", "two factor", "2fa"), "Multi-factor Authentication",
         "MFA requires more than one kind of proof to sign in, such as a password plus an authenticator approval.",
         "If a password is stolen, the second factor can make account access harder for an attacker.",
         "Enable MFA, prefer authenticator apps or passkeys where available, and never approve unexpected login prompts."),
        (("brute force",), "Brute-force Attack",
         "A brute-force attack repeatedly tries possible passwords or keys until one works.",
         "An attacker might try many password combinations against an account.",
         "Use long unique passwords, MFA, rate limiting and account lockout protections."),
        (("sql injection", "sqli"), "SQL Injection",
         "SQL injection happens when untrusted input is treated as part of a database query.",
         "A vulnerable login form may accidentally combine user input directly into SQL code.",
         "Use parameterized queries, input validation and least-privilege database accounts."),
        (("xss", "cross site scripting"), "Cross-site Scripting",
         "XSS is a web vulnerability where attacker-controlled script runs in another user's browser.",
         "It can happen when a website displays untrusted input without safely encoding it.",
         "Escape output, sanitize appropriate HTML and use a Content Security Policy."),
        (("ddos", "denial of service"), "DDoS",
         "A Distributed Denial-of-Service attack floods a service with traffic or requests from many sources so legitimate users have difficulty accessing it.",
         "A website may become extremely slow or unavailable during an attack.",
         "Use traffic filtering, rate limiting, resilient hosting and a DDoS protection provider."),
        (("zero day", "zero-day"), "Zero-day Vulnerability",
         "A zero-day is a software vulnerability that is unknown to the vendor or has no available fix at the time it is exploited.",
         "Defenders may have little time to prepare before a patch is available.",
         "Reduce exposure, monitor vendor advisories and apply security updates as soon as they are available."),
        (("ethical hacking", "penetration testing", "pen testing"), "Ethical Hacking",
         "Ethical hacking is authorised security testing used to find weaknesses so they can be fixed.",
         "A penetration tester works within an agreed scope and reports findings responsibly.",
         "Always obtain written permission and test only systems included in the approved scope."),
        (("linux",), "Linux",
         "Linux is an open-source family of operating systems built around the Linux kernel. Distributions include Ubuntu, Debian and Fedora.",
         "Cybersecurity professionals often use Linux for servers, scripting and security tools.",
         "Start with navigation commands such as pwd, ls, cd, mkdir and cat."),
        (("python",), "Python",
         "Python is a high-level programming language known for readable syntax. It is used in automation, web development, data analysis and security scripting.",
         "A variable stores a value, a function groups reusable instructions, and a loop repeats work.",
         "Practise variables, conditions, loops, functions, lists, dictionaries and file handling."),
        (("api", "rest api"), "API",
         "An API is a defined way for software components to communicate. A REST API commonly uses HTTP methods such as GET, POST, PUT and DELETE.",
         "Your NeuralShield frontend sends a POST request to Flask's /analyze route and receives JSON.",
         "Validate inputs, handle errors and protect secrets on the server."),
        (("flask",), "Flask",
         "Flask is a lightweight Python web framework used to create web applications and API routes.",
         "A route such as /health can return JSON to show that a backend is running.",
         "Learn routes, request data, JSON responses, templates and error handling."),
        (("database", "sqlite", "sql"), "Databases",
         "A database stores information in an organised way. SQLite is a lightweight relational database that stores data in a local file.",
         "A table contains rows and columns; SQL is used to create, read, update and delete records.",
         "Use parameterized SQL queries and make regular backups."),
        (("ip address", "ipv4", "ipv6"), "IP Address",
         "An IP address identifies an interface on an IP network. IPv4 uses 32 bits and IPv6 uses 128 bits.",
         "A private IPv4 example is 192.168.1.10; public addresses can be routed across the internet.",
         "Do not expose private network details publicly unless needed."),
        (("port", "ports"), "Network Ports",
         "A port number identifies an application endpoint on a device. TCP and UDP each have port numbers from 0 to 65535.",
         "HTTPS commonly uses TCP port 443; DNS commonly uses port 53.",
         "Expose only the services you need and restrict access with firewall rules."),
        (("social engineering",), "Social Engineering",
         "Social engineering manipulates people into revealing information or performing unsafe actions.",
         "An attacker may pretend to be technical support and create urgency to obtain a password.",
         "Pause, verify the person's identity through another channel and never share credentials."),
        (("what is cybersecurity", "cybersecurity"), "Cybersecurity",
         "Cybersecurity is the practice of protecting computers, networks, applications and data from unauthorised access, damage and disruption.",
         "It includes prevention, detection, response and recovery.",
         "Start with networking basics, operating systems, programming and security fundamentals.")
    ]

    if context_result:
        r = context_result
        return (
            f"Your selected content was classified as {r.get('risk', 'UNKNOWN')} "
            f"with a score of {r.get('risk_score', r.get('score', 0))}/100. "
            f"Findings: {'; '.join(r.get('reasons', [])[:4])}. "
            "This is a rule-based result, not a guarantee. Would you like me to explain one of these findings?"
        )

    for keywords, title, definition, example, advice in topics:
        if any(word in q for word in keywords):
            return (
                f"{title}\n\n{definition}\n\nExample: {example}\n\n"
                f"Remember: {advice}\n\nYou can ask me to explain this with a diagram-style example or in exam-answer format."
            )

    follow_up_phrases = ("explain more", "more detail", "give example", "simple example",
                         "why is that", "how does it work", "continue", "in simple words")
    if any(phrase in q for phrase in follow_up_phrases) and history:
        previous = next((item.get("content", "") for item in reversed(history)
                         if item.get("role") == "assistant"), "")
        if previous:
            return (
                "Sure. Let me explain the previous point more simply.\n\n"
                + previous[:1200]
                + "\n\nThink of it this way: first understand the main purpose, then learn how it works, and finally remember one real-world example."
            )

    if any(greet in q for greet in ("hi", "hello", "hey", "good morning", "good evening")):
        return (
            "Hello! 😊 You can ask me your own questions about cybersecurity, networking, "
            "ethical hacking, Python, Flask, databases, programming or your NeuralShield project. "
            "You are not limited to the suggested questions."
        )

    return (
        "I can help with cybersecurity and computer-science learning, including networking, "
        "ethical hacking, operating systems, Python, Flask, databases, web development and "
        "your NeuralShield project. I do not have the external AI model connected right now, "
        "so I may not know every open-ended topic yet. Try asking about a specific concept, "
        "or configure an OpenAI API key on the Flask backend for broader conversational answers."
    )


def _openai_response(message, history, context_result=None):
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None

    model = os.environ.get("OPENAI_MODEL", "gpt-6.2-sol")
    conversation = []

    for item in (history or [])[-12:]:
        role = item.get("role")
        content = str(item.get("content", ""))[:3000]
        if role in {"user", "assistant"} and content:
            conversation.append({"role": role, "content": content})

    conversation.append({"role": "user", "content": message})

    instructions = AI_INSTRUCTIONS
    if context_result:
        instructions += (
            "\\n\\nLatest NeuralShield scan context (use only if relevant to the user's question): "
            + json.dumps({
                "risk": context_result.get("risk"),
                "score": context_result.get("risk_score", context_result.get("score")),
                "reasons": context_result.get("reasons", [])[:5],
                "module": context_result.get("module")
            })
        )

    payload = json.dumps({
        "model": model,
        "instructions": instructions,
        "input": conversation,
        "max_output_tokens": 800
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.openai.com/v1/responses",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        },
        method="POST"
    )

    with urllib.request.urlopen(req, timeout=45) as response:
        result = json.loads(response.read().decode("utf-8"))

    if result.get("output_text"):
        return result["output_text"].strip()

    chunks = []
    for output_item in result.get("output", []):
        if output_item.get("type") == "message":
            for content_item in output_item.get("content", []):
                if content_item.get("type") == "output_text":
                    chunks.append(content_item.get("text", ""))

    answer = "\n".join(part for part in chunks if part).strip()
    return answer or "I could not create a response. Please try asking in a different way."


@app.route("/ai-chat", methods=["POST"])
def ai_chat():

    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()

    if not message:
        return jsonify({
            "success": False,
            "reply": "Please enter a question."
        }), 400

    if len(message) > 4000:
        return jsonify({
            "success": False,
            "reply": "Please keep each message under 4,000 characters."
        }), 400

    history = data.get("history", [])
    if not isinstance(history, list):
        history = []

    selected_text = str(data.get("selectedText", "")).strip()
    context_result = None

    if selected_text:
        context_result = analyze_threat(selected_text, "text")

    try:
        scan_context_terms = ("this scan", "latest scan", "this result", "analysis result",
                              "selected message", "what does this result", "explain my scan")
        relevant_context = context_result if any(
            term in message.lower() for term in scan_context_terms
        ) else None
        reply = _openai_response(message, history, relevant_context)
        mode = "openai" if reply else "built-in"

    except urllib.error.HTTPError as error:
        error_body = error.read().decode("utf-8", errors="replace")[:500]
        app.logger.error("OpenAI API error %s: %s", error.code, error_body)
        return jsonify({
            "success": False,
            "reply": "The external AI service returned an error. Check the API key, model name and API account, then try again.",
            "mode": "openai-error"
        }), 502

    except Exception:
        app.logger.exception("AI Agent request failed")
        return jsonify({
            "success": False,
            "reply": "I could not reach the external AI service. Check your internet connection and try again.",
            "mode": "openai-error"
        }), 502

    if not reply:
        reply = _offline_ai_reply(message, history, context_result)

    return jsonify({
        "success": True,
        "reply": reply,
        "context": context_result,
        "mode": mode
    })


# =====================================================
# 15. GLOBAL THREAT INTELLIGENCE (DEMO DATA)
# =====================================================

@app.route("/threat-intelligence", methods=["GET"])
def threat_intelligence():

    # Clearly labelled sample records for demonstration. This is not a live feed.
    events = [
        {"id": "TI-1001", "country": "India", "city": "Chennai", "x": 70, "y": 48,
         "type": "Phishing simulation", "severity": "HIGH", "confidence": "Demo record"},
        {"id": "TI-1002", "country": "United States", "city": "Virginia", "x": 23, "y": 37,
         "type": "Credential abuse simulation", "severity": "CRITICAL", "confidence": "Demo record"},
        {"id": "TI-1003", "country": "Germany", "city": "Frankfurt", "x": 49, "y": 31,
         "type": "Malware delivery simulation", "severity": "MEDIUM", "confidence": "Demo record"},
        {"id": "TI-1004", "country": "Singapore", "city": "Singapore", "x": 77, "y": 61,
         "type": "Scanning activity simulation", "severity": "LOW", "confidence": "Demo record"},
        {"id": "TI-1005", "country": "Brazil", "city": "Sao Paulo", "x": 33, "y": 72,
         "type": "Botnet activity simulation", "severity": "HIGH", "confidence": "Demo record"},
        {"id": "TI-1006", "country": "Japan", "city": "Tokyo", "x": 85, "y": 39,
         "type": "Suspicious login simulation", "severity": "MEDIUM", "confidence": "Demo record"}
    ]

    return jsonify({
        "success": True,
        "feed_type": "SIMULATED DEMONSTRATION DATA",
        "live_feed": False,
        "total_events": len(events),
        "events": events
    })


# =====================================================
# 16. DIGITAL FORENSICS LAB
# =====================================================

def _file_entropy(file_bytes):
    if not file_bytes:
        return 0.0
    counts = [0] * 256
    for value in file_bytes:
        counts[value] += 1
    total = len(file_bytes)
    return round(-sum((count / total) * math.log2(count / total)
                      for count in counts if count), 3)


def _identify_file_type(data):
    if data.startswith(b"MZ"):
        return "Windows executable (PE signature)"
    if data.startswith(b"\x7fELF"):
        return "Linux executable (ELF signature)"
    if data.startswith(b"%PDF-"):
        return "PDF document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP-based archive / Office document"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF image"
    if data.startswith(b"Rar!\x1a\x07"):
        return "RAR archive"
    if data.startswith(b"SQLite format 3"):
        return "SQLite database"
    return "Unknown / unrecognised signature"


@app.route("/forensics/analyze", methods=["POST"])
def forensics_analyze():

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"success": False, "message": "Choose a file to examine."}), 400

    file_bytes = uploaded.read()
    if not file_bytes:
        return jsonify({"success": False, "message": "The selected file is empty."}), 400
    if len(file_bytes) > 2 * 1024 * 1024:
        return jsonify({"success": False, "message": "Maximum file size is 2 MB."}), 413

    filename = os.path.basename(uploaded.filename).replace("\\", "_")[:180]
    extension = os.path.splitext(filename)[1].lower()
    detected_type = _identify_file_type(file_bytes)
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    entropy = _file_entropy(file_bytes)

    findings = [
        "The file was read as data only. NeuralShield did not execute it.",
        "SHA-256 was calculated to support file identification and integrity checking."
    ]

    risk = "LOW"
    executable_extensions = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".msi", ".jar"}
    if extension in executable_extensions or "executable" in detected_type.lower():
        risk = "REVIEW"
        findings.append("The extension or file signature indicates executable content. Do not run an unknown file.")

    signature_extension_map = {
        "PDF document": {".pdf"},
        "PNG image": {".png"},
        "JPEG image": {".jpg", ".jpeg"},
        "GIF image": {".gif"},
        "ZIP-based archive / Office document": {".zip", ".docx", ".xlsx", ".pptx"},
        "RAR archive": {".rar"}
    }
    allowed_ext = signature_extension_map.get(detected_type)
    if allowed_ext and extension not in allowed_ext:
        risk = "REVIEW"
        findings.append("The file extension does not match the detected file signature. Verify its source.")

    if entropy >= 7.5:
        findings.append("The file has high byte entropy. This can occur in compressed or encrypted files and is not proof of malware.")
    elif entropy >= 6.5:
        findings.append("The file has moderately high byte entropy. This measurement alone cannot determine whether a file is malicious.")

    if detected_type.startswith("Unknown"):
        findings.append("The file type could not be identified from the supported header signatures.")

    now = datetime.now().isoformat(timespec="seconds")
    user_id = get_current_user_id()
    connection = get_connection()
    cursor = connection.execute("""
        INSERT INTO forensic_reports
        (user_id, filename, file_size, sha256, detected_type, entropy, risk, findings, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (user_id, filename, len(file_bytes), sha256, detected_type,
          entropy, risk, json.dumps(findings), now))
    report_id = cursor.lastrowid
    connection.commit()
    connection.close()

    return jsonify({
        "success": True,
        "report_id": report_id,
        "filename": filename,
        "file_size": len(file_bytes),
        "sha256": sha256,
        "detected_type": detected_type,
        "entropy": entropy,
        "risk": risk,
        "findings": findings,
        "created_at": now,
        "note": "Static file metadata and signature review only. This is not antivirus scanning."
    })


@app.route("/forensics/history", methods=["GET"])
def forensics_history():

    connection = get_connection()
    rows = connection.execute("""
        SELECT id, filename, file_size, sha256, detected_type, entropy, risk, findings, created_at
        FROM forensic_reports
        WHERE user_id IS ?
        ORDER BY id DESC LIMIT 30
    """, (get_current_user_id(),)).fetchall()
    connection.close()

    reports = []
    for row in rows:
        item = dict(row)
        try:
            item["findings"] = json.loads(item["findings"] or "[]")
        except json.JSONDecodeError:
            item["findings"] = []
        reports.append(item)

    return jsonify({"success": True, "reports": reports})


# =====================================================
# 17. AUTHORISED ATTACK SURFACE DISCOVERY
# =====================================================

SURFACE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    8080: "HTTP alternate", 8443: "HTTPS alternate", 27017: "MongoDB"
}


@app.route("/attack-surface/assess", methods=["POST"])
def attack_surface_assess():

    data = request.get_json(silent=True) or {}
    target = str(data.get("target", "")).strip()

    if not target or len(target) > 253 or any(char in target for char in "/?#@"):
        return jsonify({
            "success": False,
            "message": "Enter a hostname or IP address only, without a URL path."
        }), 400

    try:
        addresses = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        resolved_ips = sorted({entry[4][0] for entry in addresses})
    except socket.gaierror:
        return jsonify({"success": False, "message": "The target could not be resolved."}), 400

    if not resolved_ips:
        return jsonify({"success": False, "message": "No IP address was resolved for this target."}), 400

    # Restrict active checks to local/private lab systems. Public targets are rejected.
    parsed_ips = []
    for address in resolved_ips:
        ip_obj = ipaddress.ip_address(address)
        if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local):
            return jsonify({
                "success": False,
                "message": "For safety, active checks are limited to localhost, private LAN and link-local lab targets. Public internet targets are not scanned."
            }), 403
        parsed_ips.append(address)

    target_ip = parsed_ips[0]
    open_ports = []

    for port, service in SURFACE_PORTS.items():
        try:
            with socket.create_connection((target_ip, port), timeout=0.22):
                open_ports.append({"port": port, "service": service, "state": "OPEN"})
        except (OSError, TimeoutError):
            pass

    sensitive = {21, 23, 139, 445, 3306, 3389, 5432, 27017}
    exposed_sensitive = [item for item in open_ports if item["port"] in sensitive]

    if exposed_sensitive:
        risk = "REVIEW"
        advice = "Review whether the discovered services are required. Restrict administrative and database ports to trusted hosts."
    elif open_ports:
        risk = "LOW"
        advice = "Open services were found. Confirm that each service is required and protected by appropriate authentication and firewall rules."
    else:
        risk = "NO OPEN PORTS FOUND"
        advice = "No ports from the limited demonstration port list responded. This does not prove the host has no exposed services."

    created_at = datetime.now().isoformat(timespec="seconds")
    connection = get_connection()
    cursor = connection.execute("""
        INSERT INTO asset_assessments (user_id, target, resolved_ip, open_ports, risk, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (get_current_user_id(), target, target_ip, json.dumps(open_ports), risk, created_at))
    assessment_id = cursor.lastrowid
    connection.commit()
    connection.close()

    return jsonify({
        "success": True,
        "assessment_id": assessment_id,
        "target": target,
        "resolved_ip": target_ip,
        "checked_ports": len(SURFACE_PORTS),
        "open_ports": open_ports,
        "risk": risk,
        "recommendation": advice,
        "created_at": created_at,
        "scope": "Local/private/link-local lab targets only"
    })


@app.route("/attack-surface/history", methods=["GET"])
def attack_surface_history():

    connection = get_connection()
    rows = connection.execute("""
        SELECT id, target, resolved_ip, open_ports, risk, created_at
        FROM asset_assessments
        WHERE user_id IS ?
        ORDER BY id DESC LIMIT 30
    """, (get_current_user_id(),)).fetchall()
    connection.close()

    records = []
    for row in rows:
        item = dict(row)
        try:
            item["open_ports"] = json.loads(item["open_ports"] or "[]")
        except json.JSONDecodeError:
            item["open_ports"] = []
        records.append(item)

    return jsonify({"success": True, "assessments": records})


# =====================================================
# 15. FILE UPLOAD ERROR HANDLER
# =====================================================

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "success": False,
        "message": "File too large. Maximum upload size is 2 MB."
    }), 413


# =====================================================
# 16. START FLASK SERVER
# =====================================================

if __name__ == "__main__":

    print("--------------------------------------")
    print(" NEURALSHIELD AI BACKEND")
    print("--------------------------------------")
    print("Flask server: Starting")
    print("Database: Connected")
    print("Threat Analyzer: Ready")
    print("Network Analyzer: Ready")
    print("AI Agent: Ready")
    print("Server: http://127.0.0.1:5000")
    print("--------------------------------------")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
