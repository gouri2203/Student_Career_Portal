# Student Career & Internship Portal

A beginner-friendly full-stack web app built with **Flask + SQLite + HTML/CSS/JS**.
Students register, build a profile, upload a resume, browse/search internships, apply and
track status. An admin manages listings and updates application statuses.

## Features
- Home page with featured internships
- Registration / login / logout (hashed passwords, password rules, CSRF protection)
- Student profile with resume upload (PDF/DOCX only, max 2 MB)
- Internship search (title/company), skill and location filters, details page
- Apply once per internship (enforced in the database), withdraw while status is "Applied"
- Application history with colour-coded status tracking
- Dashboard with status counts and skill-based recommendations
- Admin dashboard: stats, add/edit/delete internships, delete expired ones,
  view applications, download resumes, change application status

## Setup
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

`database.db` is created automatically on first run and seeded with sample internships.

## Default admin
- Email: `admin@portal.com`
- Password: `Admin@123`

Change this after first login (or edit it in `init_db()` before the first run).

## Folder structure
```
Student_Career_Portal/
  app.py              # routes, database, auth
  database.db         # created automatically
  requirements.txt
  static/
    css/style.css
    js/script.js
  uploads/            # resumes (kept outside static/ so they are not public)
  templates/
    base.html  index.html  register.html  login.html  dashboard.html
    profile.html  internships.html  internship_details.html  applications.html
    admin.html  admin_edit.html  error.html
```

## Database
| Table | Key columns |
|---|---|
| users | id, name, email, password_hash, **role** (student/admin), college, department, skills, interests, resume |
| internships | id, title, company, location, skills, description, stipend, duration, deadline |
| applications | id, student_id -> users, internship_id -> internships, cover_letter, status, UNIQUE(student_id, internship_id) |

Admin and students share the `users` table, separated by the `role` column.

## Before deploying
Set a real `SECRET_KEY` environment variable, turn off `debug=True`, and serve with
gunicorn behind HTTPS.
