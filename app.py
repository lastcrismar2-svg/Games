import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
DATABASE = os.path.join(app.root_path, "circle.db")
UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "webp"}
AVATAR_COLORS = {"#1877f2", "#31a24c", "#8e44ad", "#f39c12", "#e74c3c"}


@contextmanager
def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                avatar_color TEXT NOT NULL DEFAULT '#6c63ff',
                bio TEXT NOT NULL DEFAULT '',
                avatar_path TEXT
            );
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                image_path TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS likes (
                user_id INTEGER NOT NULL,
                post_id INTEGER NOT NULL,
                PRIMARY KEY (user_id, post_id),
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (post_id) REFERENCES posts(id)
            );
            CREATE TABLE IF NOT EXISTS friendships (
                requester_id INTEGER NOT NULL,
                addressee_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                PRIMARY KEY (requester_id, addressee_id),
                FOREIGN KEY (requester_id) REFERENCES users(id),
                FOREIGN KEY (addressee_id) REFERENCES users(id)
            );
            """
        )
        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "avatar_path" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN avatar_path TEXT")
        post_columns = {row["name"] for row in db.execute("PRAGMA table_info(posts)")}
        if "image_path" not in post_columns:
            db.execute("ALTER TABLE posts ADD COLUMN image_path TEXT")


def save_image(upload):
    if not upload or not upload.filename:
        return None

    extension = Path(secure_filename(upload.filename)).suffix.lower().lstrip(".")
    if extension not in ALLOWED_IMAGE_EXTENSIONS:
        raise ValueError("Choose a JPG, PNG, GIF, or WEBP image.")

    content = upload.stream.read()
    upload.stream.seek(0)
    valid_signatures = {
        "jpg": content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"),
        "jpeg": content.startswith(b"\xff\xd8\xff") and content.endswith(b"\xff\xd9"),
        "png": content.startswith(b"\x89PNG\r\n\x1a\n")
        and b"IEND" in content[-16:],
        "gif": content.startswith((b"GIF87a", b"GIF89a")) and content.endswith(b"\x3b"),
        "webp": content.startswith(b"RIFF")
        and content[8:12] == b"WEBP"
        and len(content) >= 30,
    }
    if not valid_signatures[extension]:
        raise ValueError("That file does not appear to be a valid image.")

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    filename = f"{uuid.uuid4().hex}.{extension}"
    upload.save(os.path.join(UPLOAD_FOLDER, filename))
    return f"uploads/{filename}"


@app.after_request
def prevent_content_sniffing(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.before_request
def ensure_database():
    if not hasattr(app, "_database_ready"):
        init_db()
        app._database_ready = True


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    with get_db() as db:
        return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


@app.context_processor
def inject_user():
    return {"me": current_user()}


@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    with get_db() as db:
        posts = db.execute(
            """
            SELECT p.*, u.name, u.avatar_color, u.avatar_path,
                   (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS like_count,
                   EXISTS(SELECT 1 FROM likes l WHERE l.post_id = p.id AND l.user_id = ?) AS liked
            FROM posts p
            JOIN users u ON u.id = p.user_id
            ORDER BY p.id DESC
            """,
            (user["id"],),
        ).fetchall()

        feed = []
        for post in posts:
            comments = db.execute(
                """
                SELECT c.*, u.name, u.avatar_color, u.avatar_path
                FROM comments c JOIN users u ON u.id = c.user_id
                WHERE c.post_id = ? ORDER BY c.id ASC
                """,
                (post["id"],),
            ).fetchall()
            feed.append((post, comments))

        people = db.execute(
            "SELECT id, name, avatar_color, avatar_path FROM users WHERE id != ? LIMIT 6",
            (user["id"],),
        ).fetchall()

    return render_template("feed.html", feed=feed, people=people)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or not email or len(password) < 6:
            flash("Please provide a name, email, and password of at least 6 characters.")
            return redirect(url_for("register"))

        try:
            with get_db() as db:
                cursor = db.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password)),
                )
                db.commit()
                session["user_id"] = cursor.lastrowid
            return redirect(url_for("index"))
        except sqlite3.IntegrityError:
            flash("That email is already registered.")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            return redirect(url_for("index"))
        flash("Invalid email or password.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/search")
def search():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    query = request.args.get("q", "").strip()
    users = []
    posts = []
    if query:
        with get_db() as db:
            users = db.execute(
                "SELECT id, name, avatar_color, avatar_path, bio FROM users "
                "WHERE name LIKE ? OR email LIKE ? ORDER BY name LIMIT 20",
                (f"%{query}%", f"%{query}%"),
            ).fetchall()
            posts = db.execute(
                "SELECT p.id, p.body, p.created_at, p.image_path, u.id AS user_id, u.name, u.avatar_color, u.avatar_path "
                "FROM posts p JOIN users u ON u.id = p.user_id "
                "WHERE p.body LIKE ? ORDER BY p.id DESC LIMIT 20",
                (f"%{query}%",),
            ).fetchall()
    return render_template("search.html", query=query, users=users, posts=posts)


@app.route("/friends")
def friends():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        friend_ids = db.execute(
            "SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END AS friend_id "
            "FROM friendships "
            "WHERE (requester_id = ? OR addressee_id = ?) AND status = 'accepted'",
            (user["id"], user["id"], user["id"]),
        ).fetchall()
        ids = [row["friend_id"] for row in friend_ids]
        friends_list = []
        if ids:
            placeholders = ",".join("?" for _ in ids)
            friends_list = db.execute(
                f"SELECT id, name, avatar_color, avatar_path, bio FROM users WHERE id IN ({placeholders})",
                ids,
            ).fetchall()
        suggestions = db.execute(
            "SELECT id, name, avatar_color, avatar_path, bio FROM users WHERE id != ? LIMIT 12",
            (user["id"],),
        ).fetchall()
    return render_template("friends.html", friends=friends_list, suggestions=suggestions)


@app.route("/messages")
def messages():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        people = db.execute(
            "SELECT id, name, avatar_color, avatar_path, bio FROM users WHERE id != ? LIMIT 20",
            (user["id"],),
        ).fetchall()
    return render_template("list_page.html", page_title="Messages", page_icon="▱",
                           empty_text="Choose a person to start a conversation.",
                           people=people)


@app.route("/notifications")
def notifications():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        items = db.execute(
            """
            SELECT c.created_at, c.body, u.name, u.avatar_color, u.avatar_path, p.id AS post_id
            FROM comments c
            JOIN posts p ON p.id = c.post_id
            JOIN users u ON u.id = c.user_id
            WHERE p.user_id = ? AND c.user_id != ?
            UNION ALL
            SELECT p.created_at, 'liked your post' AS body, u.name, u.avatar_color, u.avatar_path, p.id AS post_id
            FROM likes l
            JOIN posts p ON p.id = l.post_id
            JOIN users u ON u.id = l.user_id
            WHERE p.user_id = ? AND l.user_id != ?
            ORDER BY created_at DESC LIMIT 30
            """,
            (user["id"], user["id"], user["id"], user["id"]),
        ).fetchall()
    return render_template("notifications.html", items=items)


@app.route("/groups")
def groups():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("list_page.html", page_title="Groups", page_icon="◉",
                           empty_text="No groups yet. Your communities will appear here.")


@app.route("/marketplace")
def marketplace():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("list_page.html", page_title="Marketplace", page_icon="▰",
                           empty_text="Marketplace is ready. Items you add will appear here.")


@app.route("/watch")
def watch():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("list_page.html", page_title="Watch", page_icon="▶",
                           empty_text="No videos yet. Share a post to start the feed.")


@app.route("/posts", methods=["POST"])
def create_post():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    body = request.form.get("body", "").strip()
    image = request.files.get("image")
    if not body and not (image and image.filename):
        flash("Write something or choose a photo to create a post.")
        return redirect(url_for("index"))
    try:
        image_path = save_image(image)
    except ValueError as error:
        flash(str(error))
        return redirect(url_for("index"))
    if body or image_path:
        with get_db() as db:
            db.execute(
                "INSERT INTO posts (user_id, body, created_at, image_path) VALUES (?, ?, ?, ?)",
                (user["id"], body, datetime.utcnow().isoformat(), image_path),
            )
            db.commit()
    return redirect(url_for("index"))


@app.route("/posts/<int:post_id>/like", methods=["POST"])
def toggle_like(post_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        existing = db.execute(
            "SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?", (user["id"], post_id)
        ).fetchone()
        if existing:
            db.execute("DELETE FROM likes WHERE user_id = ? AND post_id = ?", (user["id"], post_id))
        else:
            db.execute("INSERT INTO likes (user_id, post_id) VALUES (?, ?)", (user["id"], post_id))
        db.commit()
    return redirect(url_for("index"))


@app.route("/posts/<int:post_id>/comments", methods=["POST"])
def create_comment(post_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    body = request.form.get("body", "").strip()
    if body:
        with get_db() as db:
            db.execute(
                "INSERT INTO comments (post_id, user_id, body, created_at) VALUES (?, ?, ?, ?)",
                (post_id, user["id"], body, datetime.utcnow().isoformat()),
            )
            db.commit()
    return redirect(url_for("index"))


@app.route("/posts/<int:post_id>/delete", methods=["POST"])
def delete_post(post_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        post = db.execute("SELECT user_id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if post and post["user_id"] == user["id"]:
            db.execute("DELETE FROM comments WHERE post_id = ?", (post_id,))
            db.execute("DELETE FROM likes WHERE post_id = ?", (post_id,))
            db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            db.commit()
    return redirect(request.referrer or url_for("index"))


@app.route("/posts/<int:post_id>/share", methods=["POST"])
def share_post(post_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        post = db.execute("SELECT body FROM posts WHERE id = ?", (post_id,)).fetchone()
        if post:
            db.execute(
                "INSERT INTO posts (user_id, body, created_at) VALUES (?, ?, ?)",
                (user["id"], f"Shared post: {post['body']}", datetime.utcnow().isoformat()),
            )
            db.commit()
    return redirect(url_for("index"))


@app.route("/users/<int:user_id>")
def profile(user_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    with get_db() as db:
        profile_user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not profile_user:
            abort(404)
        posts = db.execute(
            "SELECT * FROM posts WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()
        friendship = db.execute(
            """
            SELECT * FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
            """,
            (user["id"], user_id, user_id, user["id"]),
        ).fetchone()
    return render_template(
        "profile.html",
        profile_user=profile_user,
        posts=posts,
        friendship=friendship,
    )


@app.route("/users/<int:user_id>/friend", methods=["POST"])
def toggle_friend(user_id):
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user["id"] == user_id:
        return redirect(url_for("profile", user_id=user_id))

    with get_db() as db:
        existing = db.execute(
            """
            SELECT * FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
            """,
            (user["id"], user_id, user_id, user["id"]),
        ).fetchone()
        if existing:
            db.execute(
                "DELETE FROM friendships WHERE (requester_id = ? AND addressee_id = ?) "
                "OR (requester_id = ? AND addressee_id = ?)",
                (user["id"], user_id, user_id, user["id"]),
            )
        else:
            db.execute(
                "INSERT INTO friendships (requester_id, addressee_id, status) VALUES (?, ?, 'accepted')",
                (user["id"], user_id),
            )
        db.commit()
    return redirect(url_for("profile", user_id=user_id))


@app.route("/profile/edit", methods=["GET", "POST"])
def edit_profile():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        bio = request.form.get("bio", "").strip()
        avatar_color = request.form.get("avatar_color", "#1877f2")
        if not name or len(name) > 80 or len(bio) > 160:
            flash("Name is required (up to 80 characters) and bio must be under 160 characters.")
            return redirect(url_for("edit_profile"))
        if avatar_color not in AVATAR_COLORS:
            flash("Choose one of the available profile colors.")
            return redirect(url_for("edit_profile"))
        try:
            avatar_path = save_image(request.files.get("avatar"))
        except ValueError as error:
            flash(str(error))
            return redirect(url_for("edit_profile"))
        with get_db() as db:
            if avatar_path:
                db.execute(
                    "UPDATE users SET name = ?, bio = ?, avatar_color = ?, avatar_path = ? WHERE id = ?",
                    (name, bio, avatar_color, avatar_path, user["id"]),
                )
            else:
                db.execute(
                    "UPDATE users SET name = ?, bio = ?, avatar_color = ? WHERE id = ?",
                    (name, bio, avatar_color, user["id"]),
                )
            db.commit()
        flash("Profile updated.")
        return redirect(url_for("profile", user_id=user["id"]))
    return render_template("edit_profile.html", user=user)


@app.errorhandler(413)
def request_entity_too_large(_error):
    flash("Images must be smaller than 6 MB.")
    destination = url_for("edit_profile") if request.endpoint == "edit_profile" else url_for("index")
    return redirect(destination)


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
