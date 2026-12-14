import os
from datetime import datetime, timezone
from functools import wraps

import click
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, url_for
from flask_bcrypt import Bcrypt
from flask_login import (
    LoginManager, UserMixin, current_user, login_required,
    login_user, logout_user
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import select

load_dotenv()

app = Flask(__name__)
app.config.from_object("config.Config")

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to view that page."
login_manager.login_message_category = "warning"
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"],
                  storage_uri="memory://")

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(30), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(10), nullable=False, default="user")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)

class LoginEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username_entered = db.Column(db.String(30), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    success = db.Column(db.Boolean, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

def roles_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in allowed_roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator

@app.context_processor
def inject_year():
    return {"current_year": datetime.now().year}

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not (3 <= len(username) <= 30) or not username.replace("_", "").isalnum():
            flash("Username must be 3–30 characters and use only letters, numbers, or underscores.", "danger")
        elif len(email) > 120 or "@" not in email:
            flash("Enter a valid email address.", "danger")
        elif len(password) < 10 or len(password) > 72:
            flash("Password must be 10–72 characters long.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif db.session.scalar(select(User).where((User.username == username) | (User.email == email))):
            flash("That username or email is already registered.", "danger")
        else:
            user = User(username=username, email=email, role="user")
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(select(User).where(User.username == username))
        valid = bool(user and user.check_password(password))
        db.session.add(LoginEvent(username_entered=username[:30], user_id=user.id if valid else None, success=valid))
        db.session.commit()
        if valid:
            login_user(user)
            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("user_dashboard"))

@app.route("/user")
@roles_required("user")
def user_dashboard():
    return render_template("user.html")

@app.route("/admin")
@roles_required("admin")
def admin_dashboard():
    users = db.session.scalars(select(User).order_by(User.created_at.desc())).all()
    events = db.session.scalars(select(LoginEvent).order_by(LoginEvent.created_at.desc()).limit(20)).all()
    return render_template("admin.html", users=users, events=events)

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

@app.errorhandler(403)
def forbidden(_error):
    return render_template("403.html"), 403

@app.cli.command("init-db")
def init_db():
    """Create database tables."""
    db.create_all()
    click.echo("Database tables created.")

@app.cli.command("create-admin")
@click.option("--username", prompt=True)
@click.option("--email", prompt=True)
@click.password_option()
@click.option("--setup-key", prompt=True, hide_input=True)
def create_admin(username, email, password, setup_key):
    """Create an administrator; never expose admin registration on the website."""
    expected = os.environ.get("ADMIN_SETUP_KEY")
    if not expected or setup_key != expected:
        raise click.ClickException("Invalid ADMIN_SETUP_KEY.")
    if len(password) < 12 or len(password) > 72:
        raise click.ClickException("Admin password must be 12–72 characters.")
    if db.session.scalar(select(User).where((User.username == username) | (User.email == email.lower()))):
        raise click.ClickException("Username or email already exists.")
    admin = User(username=username, email=email.lower(), role="admin")
    admin.set_password(password)
    db.session.add(admin)
    db.session.commit()
    click.echo("Admin account created.")

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=False)
