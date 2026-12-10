"""Student Career & Internship Portal - Flask backend.

Run:  python app.py   ->  http://127.0.0.1:5000
Default admin login:  admin@portal.com / Admin@123   (change it!)
"""
import os
import re
import secrets
import sqlite3
from datetime import date, datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")  # outside static/ so resumes are never publicly served
ALLOWED_EXTENSIONS = {"pdf", "docx"}
STATUSES = ["Applied", "Under Review", "Shortlisted", "Selected", "Rejected"]

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-change-me-in-production")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB uploads
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student', 'admin')),
    college       TEXT DEFAULT '',
    department    TEXT DEFAULT '',
    skills        TEXT DEFAULT '',
    interests     TEXT DEFAULT '',
    resume        TEXT DEFAULT '',
    created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS internships (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    company     TEXT NOT NULL,
    location    TEXT DEFAULT 'Remote',
    skills      TEXT DEFAULT '',
    description TEXT DEFAULT '',
    stipend     TEXT DEFAULT '',
    duration    TEXT DEFAULT '',
    deadline    TEXT NOT NULL,
    created_at  TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS applications (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    internship_id INTEGER NOT NULL REFERENCES internships(id) ON DELETE CASCADE,
    cover_letter  TEXT DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'Applied',
    applied_at    TEXT DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (student_id, internship_id)
);
"""

SAMPLE_INTERNSHIPS = [
    ("Python Developer Intern", "TechNova", "Bengaluru", "Python, Flask, SQL",
     "Work with our backend team building REST APIs and internal tools.",
     "Rs. 15,000/month", "3 months", "2027-03-31"),
    ("Frontend Developer Intern", "PixelWorks", "Remote", "HTML, CSS, JavaScript, React",
     "Build responsive user interfaces and collaborate with designers.",
     "Rs. 12,000/month", "2 months", "2027-02-28"),
    ("Data Analyst Intern", "InsightIQ", "Hyderabad", "Excel, SQL, Python, Power BI",
     "Clean datasets, build dashboards and present insights to the team.",
     "Rs. 10,000/month", "3 months", "2027-04-15"),
    ("UI/UX Design Intern", "DesignHive", "Remote", "Figma, Wireframing, Prototyping",
     "Design user flows and prototypes for mobile and web products.",
     "Unpaid (certificate)", "2 months", "2027-01-31"),
    ("Machine Learning Intern", "NeuralEdge", "Pune", "Python, Machine Learning, Pandas",
     "Assist in training and evaluating ML models on real datasets.",
     "Rs. 18,000/month", "6 months", "2027-05-10"),
]


def init_db():
    db = sqlite3.connect(DATABASE)
    db.executescript(SCHEMA)
    if not db.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
        db.execute(
            "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
            ("Portal Admin", "admin@portal.com", generate_password_hash("Admin@123")),
        )
    if not db.execute("SELECT 1 FROM internships").fetchone():
        db.executemany(
            "INSERT INTO internships (title, company, location, skills, description, "
            "stipend, duration, deadline) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            SAMPLE_INTERNSHIPS,
        )
    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Security helpers: login/role guards, CSRF, validation
# --------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def role_required(role):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def load_user_and_check_csrf():
    user_id = session.get("user_id")
    g.user = None
    if user_id:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if g.user is None:
            session.clear()
    if request.method == "POST":
        token = session.get("_csrf")
        if not token or token != request.form.get("_csrf"):
            abort(400, "Invalid or missing CSRF token.")


@app.context_processor
def inject_globals():
    return {"current_user": g.get("user"), "STATUSES": STATUSES, "today": date.today().isoformat()}


def valid_password(pw):
    """At least 8 chars with an uppercase letter, a lowercase letter and a digit."""
    if len(pw) < 8:
        return "Password must be at least 8 characters."
    if not re.search(r"[A-Z]", pw) or not re.search(r"[a-z]", pw) or not re.search(r"\d", pw):
        return "Password needs an uppercase letter, a lowercase letter and a digit."
    return None


def valid_email(email):
    return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) is not None


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").date().isoformat()
    except (ValueError, TypeError):
        return None


@app.template_filter("skill_list")
def skill_list(value):
    return [s.strip() for s in (value or "").split(",") if s.strip()]


@app.template_filter("initial")
def initial(value):
    return (value or "?").strip()[:1].upper()


@app.template_filter("color_idx")
def color_idx(value):
    return sum(ord(ch) for ch in (value or "")) % 6


@app.template_filter("status_class")
def status_class(status):
    return status.lower().replace(" ", "-")


# --------------------------------------------------------------------------
# Public pages & authentication
# --------------------------------------------------------------------------
CATEGORY_CARDS = [
    # (label, URL parameter, search term)
    ("Remote", "location", "Remote"),
    ("Developer roles", "q", "Developer"),
    ("Data & Analytics", "q", "Data"),
    ("Design", "q", "Design"),
]


@app.route("/")
def index():
    db = get_db()
    today_ = date.today().isoformat()

    categories = []
    for label, param, term in CATEGORY_CARDS:
        if param == "location":
            where, args = "location LIKE ?", [f"%{term}%"]
        else:
            where, args = "(title LIKE ? OR company LIKE ? OR skills LIKE ?)", [f"%{term}%"] * 3
        rows = db.execute(
            f"SELECT DISTINCT company FROM internships WHERE deadline >= ? AND {where}",
            [today_] + args).fetchall()
        categories.append({"label": label, "param": param, "term": term,
                           "count": len(rows), "companies": [r["company"] for r in rows][:4]})

    companies = db.execute(
        "SELECT company, COUNT(*) AS openings, MIN(location) AS location, MIN(skills) AS skills, "
        "MAX(location LIKE '%Remote%') AS remote FROM internships WHERE deadline >= ? "
        "GROUP BY company ORDER BY openings DESC, company LIMIT 8", (today_,)).fetchall()
    featured = db.execute(
        "SELECT * FROM internships WHERE deadline >= ? ORDER BY created_at DESC, id DESC LIMIT 6",
        (today_,)).fetchall()
    open_count = db.execute("SELECT COUNT(*) FROM internships WHERE deadline >= ?",
                            (today_,)).fetchone()[0]
    return render_template("index.html", categories=categories, companies=companies,
                           featured=featured, open_count=open_count)


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        college = request.form.get("college", "").strip()

        error = None
        if not name:
            error = "Name is required."
        elif not valid_email(email):
            error = "Enter a valid email address."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            error = valid_password(password)

        if error is None:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (name, email, password_hash, role, college) "
                    "VALUES (?, ?, ?, 'student', ?)",
                    (name, email, generate_password_hash(password), college),
                )
                db.commit()
            except sqlite3.IntegrityError:
                error = "That email is already registered."
            else:
                flash("Registration successful! Please log in.", "success")
                return redirect(url_for("login"))
        flash(error, "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['name']}!", "success")
            nxt = request.args.get("next", "")
            if nxt.startswith("/") and not nxt.startswith("//"):
                return redirect(nxt)
            return redirect(url_for("admin" if user["role"] == "admin" else "dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Student: dashboard & profile
# --------------------------------------------------------------------------
@app.route("/dashboard")
@role_required("student")
def dashboard():
    db = get_db()
    counts = {s: 0 for s in STATUSES}
    for row in db.execute(
        "SELECT status, COUNT(*) c FROM applications WHERE student_id = ? GROUP BY status",
        (g.user["id"],),
    ):
        counts[row["status"]] = row["c"]
    recent = db.execute(
        "SELECT a.*, i.title, i.company FROM applications a "
        "JOIN internships i ON i.id = a.internship_id "
        "WHERE a.student_id = ? ORDER BY a.applied_at DESC LIMIT 5",
        (g.user["id"],),
    ).fetchall()
    # Simple skill-based recommendations
    my_skills = {s.lower() for s in skill_list(g.user["skills"])}
    recommended = []
    if my_skills:
        applied_ids = {r["internship_id"] for r in db.execute(
            "SELECT internship_id FROM applications WHERE student_id = ?", (g.user["id"],))}
        for it in db.execute("SELECT * FROM internships WHERE deadline >= ?",
                             (date.today().isoformat(),)):
            if it["id"] in applied_ids:
                continue
            overlap = my_skills & {s.lower() for s in skill_list(it["skills"])}
            if overlap:
                recommended.append((len(overlap), it))
        recommended = [it for _, it in sorted(recommended, key=lambda t: -t[0])[:3]]
    return render_template("dashboard.html", counts=counts, total=sum(counts.values()),
                           recent=recent, recommended=recommended)


@app.route("/profile", methods=["GET", "POST"])
@role_required("student")
def profile():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Name cannot be empty.", "danger")
            return redirect(url_for("profile"))

        resume_name = g.user["resume"]
        file = request.files.get("resume")
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("Resume must be a PDF or DOCX file.", "danger")
                return redirect(url_for("profile"))
            ext = file.filename.rsplit(".", 1)[1].lower()
            safe = secure_filename(os.path.splitext(file.filename)[0]) or "resume"
            new_name = f"{g.user['id']}_{secrets.token_hex(4)}_{safe}.{ext}"
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], new_name))
            if resume_name:  # remove the old file
                old = os.path.join(app.config["UPLOAD_FOLDER"], resume_name)
                if os.path.exists(old):
                    os.remove(old)
            resume_name = new_name

        db = get_db()
        db.execute(
            "UPDATE users SET name=?, college=?, department=?, skills=?, interests=?, resume=? "
            "WHERE id=?",
            (name, request.form.get("college", "").strip(),
             request.form.get("department", "").strip(),
             request.form.get("skills", "").strip(),
             request.form.get("interests", "").strip(),
             resume_name, g.user["id"]),
        )
        db.commit()
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/resume/<int:user_id>")
@login_required
def download_resume(user_id):
    """Students can fetch their own resume; admins can fetch any."""
    if g.user["role"] != "admin" and g.user["id"] != user_id:
        abort(403)
    row = get_db().execute("SELECT resume FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row or not row["resume"]:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], row["resume"], as_attachment=True)


# --------------------------------------------------------------------------
# Internships: list, search, filter, details
# --------------------------------------------------------------------------
@app.route("/internships")
def internships():
    q = request.args.get("q", "").strip()
    skill = request.args.get("skill", "").strip()
    location = request.args.get("location", "").strip()

    sql = "SELECT * FROM internships WHERE deadline >= ?"
    params = [date.today().isoformat()]
    if q:
        sql += " AND (title LIKE ? OR company LIKE ? OR skills LIKE ?)"
        params += [f"%{q}%"] * 3
    if skill:
        sql += " AND skills LIKE ?"
        params.append(f"%{skill}%")
    if location:
        sql += " AND location LIKE ?"
        params.append(f"%{location}%")
    sql += " ORDER BY deadline ASC"

    db = get_db()
    rows = db.execute(sql, params).fetchall()
    all_skills = sorted({s for r in db.execute("SELECT skills FROM internships")
                         for s in skill_list(r["skills"])}, key=str.lower)
    return render_template("internships.html", internships=rows, q=q, skill=skill,
                           location=location, all_skills=all_skills)


@app.route("/internships/<int:internship_id>")
def internship_details(internship_id):
    db = get_db()
    item = db.execute("SELECT * FROM internships WHERE id = ?", (internship_id,)).fetchone()
    if item is None:
        abort(404)
    applied = None
    if g.user and g.user["role"] == "student":
        applied = db.execute(
            "SELECT * FROM applications WHERE student_id = ? AND internship_id = ?",
            (g.user["id"], internship_id)).fetchone()
    return render_template("internship_details.html", item=item, applied=applied,
                           expired=item["deadline"] < date.today().isoformat())


# --------------------------------------------------------------------------
# Student: applications
# --------------------------------------------------------------------------
@app.route("/internships/<int:internship_id>/apply", methods=["POST"])
@role_required("student")
def apply(internship_id):
    db = get_db()
    item = db.execute("SELECT * FROM internships WHERE id = ?", (internship_id,)).fetchone()
    if item is None:
        abort(404)
    if item["deadline"] < date.today().isoformat():
        flash("This internship has expired.", "danger")
        return redirect(url_for("internship_details", internship_id=internship_id))
    if not g.user["resume"]:
        flash("Please upload your resume in your profile before applying.", "warning")
        return redirect(url_for("profile"))
    try:
        db.execute(
            "INSERT INTO applications (student_id, internship_id, cover_letter) VALUES (?, ?, ?)",
            (g.user["id"], internship_id, request.form.get("cover_letter", "").strip()),
        )
        db.commit()
        flash("Application submitted!", "success")
    except sqlite3.IntegrityError:
        flash("You have already applied to this internship.", "info")
    return redirect(url_for("applications"))


@app.route("/applications")
@role_required("student")
def applications():
    rows = get_db().execute(
        "SELECT a.*, i.title, i.company, i.location FROM applications a "
        "JOIN internships i ON i.id = a.internship_id "
        "WHERE a.student_id = ? ORDER BY a.applied_at DESC", (g.user["id"],)).fetchall()
    return render_template("applications.html", applications=rows)


@app.route("/applications/<int:app_id>/withdraw", methods=["POST"])
@role_required("student")
def withdraw(app_id):
    db = get_db()
    db.execute("DELETE FROM applications WHERE id = ? AND student_id = ? AND status = 'Applied'",
               (app_id, g.user["id"]))
    db.commit()
    flash("Application withdrawn (only possible while status is 'Applied').", "info")
    return redirect(url_for("applications"))


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
@app.route("/admin")
@role_required("admin")
def admin():
    db = get_db()
    stats = {
        "students": db.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
        "internships": db.execute("SELECT COUNT(*) FROM internships").fetchone()[0],
        "applications": db.execute("SELECT COUNT(*) FROM applications").fetchone()[0],
        "expired": db.execute("SELECT COUNT(*) FROM internships WHERE deadline < ?",
                              (date.today().isoformat(),)).fetchone()[0],
    }
    internships_ = db.execute(
        "SELECT i.*, (SELECT COUNT(*) FROM applications a WHERE a.internship_id = i.id) AS apps "
        "FROM internships i ORDER BY i.deadline ASC").fetchall()
    apps = db.execute(
        "SELECT a.*, u.name AS student_name, u.email, u.college, u.skills AS student_skills, "
        "u.resume, i.title, i.company FROM applications a "
        "JOIN users u ON u.id = a.student_id "
        "JOIN internships i ON i.id = a.internship_id "
        "ORDER BY a.applied_at DESC").fetchall()
    return render_template("admin.html", stats=stats, internships=internships_, apps=apps,
                           form=None, editing=None)


def _internship_form_data():
    f = request.form
    data = {k: f.get(k, "").strip() for k in
            ("title", "company", "location", "skills", "description", "stipend", "duration")}
    data["deadline"] = parse_date(f.get("deadline", "").strip())
    if not data["title"] or not data["company"] or not data["deadline"]:
        return None
    return data


@app.route("/admin/internships/add", methods=["POST"])
@role_required("admin")
def admin_add_internship():
    data = _internship_form_data()
    if data is None:
        flash("Title, company and a valid deadline are required.", "danger")
        return redirect(url_for("admin"))
    db = get_db()
    db.execute(
        "INSERT INTO internships (title, company, location, skills, description, stipend, "
        "duration, deadline) VALUES (:title, :company, :location, :skills, :description, "
        ":stipend, :duration, :deadline)", data)
    db.commit()
    flash("Internship added.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/internships/<int:internship_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def admin_edit_internship(internship_id):
    db = get_db()
    item = db.execute("SELECT * FROM internships WHERE id = ?", (internship_id,)).fetchone()
    if item is None:
        abort(404)
    if request.method == "POST":
        data = _internship_form_data()
        if data is None:
            flash("Title, company and a valid deadline are required.", "danger")
        else:
            data["id"] = internship_id
            db.execute(
                "UPDATE internships SET title=:title, company=:company, location=:location, "
                "skills=:skills, description=:description, stipend=:stipend, "
                "duration=:duration, deadline=:deadline WHERE id=:id", data)
            db.commit()
            flash("Internship updated.", "success")
            return redirect(url_for("admin"))
    return render_template("admin_edit.html", item=item)


@app.route("/admin/internships/<int:internship_id>/delete", methods=["POST"])
@role_required("admin")
def admin_delete_internship(internship_id):
    db = get_db()
    db.execute("DELETE FROM internships WHERE id = ?", (internship_id,))
    db.commit()
    flash("Internship deleted.", "info")
    return redirect(url_for("admin"))


@app.route("/admin/internships/delete-expired", methods=["POST"])
@role_required("admin")
def admin_delete_expired():
    db = get_db()
    cur = db.execute("DELETE FROM internships WHERE deadline < ?", (date.today().isoformat(),))
    db.commit()
    flash(f"Deleted {cur.rowcount} expired internship(s).", "info")
    return redirect(url_for("admin"))


@app.route("/admin/applications/<int:app_id>/status", methods=["POST"])
@role_required("admin")
def admin_update_status(app_id):
    status = request.form.get("status")
    if status not in STATUSES:
        abort(400)
    db = get_db()
    db.execute("UPDATE applications SET status = ? WHERE id = ?", (status, app_id))
    db.commit()
    flash("Application status updated.", "success")
    return redirect(url_for("admin") + "#applications")


# --------------------------------------------------------------------------
# Error pages
# --------------------------------------------------------------------------
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(400)
@app.errorhandler(413)
def handle_error(err):
    messages = {400: "Bad request.", 403: "You don't have permission to view this page.",
                404: "Page not found.", 413: "File too large (max 2 MB)."}
    return render_template("error.html", code=err.code,
                           message=messages.get(err.code, err.description)), err.code


init_db()

if __name__ == "__main__":
    app.run(debug=True)