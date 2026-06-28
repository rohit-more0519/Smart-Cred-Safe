from encryption import encrypt_password, decrypt_password 
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, jsonify
from flask_mysqldb import MySQL
from werkzeug.security import generate_password_hash, check_password_hash, generate_password_hash as generate_hash
from functools import wraps
import secrets
import string
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
import io
import os
import uuid

app = Flask(__name__)

# Gmail SMTP Configuration
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'rm8105562@gmail.com'  # Your Gmail
app.config['MAIL_PASSWORD'] = 'ughjeqnyewkmooeq'    # Your app password (without spaces)
app.config['MAIL_DEFAULT_SENDER'] = 'rm8105562@gmail.com'
app.config['MAIL_TIMEOUT'] = 10  # seconds
app.config['MAIL_DEBUG'] = True  # Set to False in production

# File upload configuration
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10MB max file size
ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 
    'xls', 'xlsx', 'ppt', 'pptx', 'zip', 'rar', 'csv', 'json'
}

# ⭐ SECRET KEY (must be here)
app.secret_key = "credsafe_secret_key"

# MySQL Configuration
app.config["MYSQL_HOST"] = "localhost"
app.config["MYSQL_USER"] = "root"
app.config["MYSQL_PASSWORD"] = "root"
app.config["MYSQL_DB"] = "credsafe"
app.config["MYSQL_PORT"] = 3306

mysql = MySQL(app)

# Helper functions
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_file_icon(file_type):
    """Return appropriate icon for file type"""
    if file_type.startswith('image/'):
        return 'fa-image'
    elif file_type == 'application/pdf':
        return 'fa-file-pdf'
    elif file_type.startswith('text/'):
        return 'fa-file-alt'
    elif 'word' in file_type:
        return 'fa-file-word'
    elif 'excel' in file_type or 'spreadsheet' in file_type:
        return 'fa-file-excel'
    elif 'powerpoint' in file_type or 'presentation' in file_type:
        return 'fa-file-powerpoint'
    elif 'zip' in file_type or 'rar' in file_type:
        return 'fa-file-archive'
    else:
        return 'fa-file'

# ROOT ROUTE - Redirect to login
@app.route("/")
def index():
    return redirect(url_for("login"))

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login", next=request.url))
        return f(*args, **kwargs)
    return decorated_function

# REGISTER
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        
        if not all([email, password]):
            flash("Please fill in all fields.", "danger")
            return render_template("register.html")
            
        try:
            # Use direct hashing for authentication (standard approach)
            hashed_password = generate_password_hash(password)

            cur = mysql.connection.cursor()
            cur.execute(
                "INSERT INTO users (email, password_hash) VALUES (%s, %s)",
                (email, hashed_password)
            )
            mysql.connection.commit()
            cur.close()
            
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))
            
        except Exception as e:
            mysql.connection.rollback()
            flash("An error occurred during registration. Please try again.", "danger")
            app.logger.error(f"Registration error: {str(e)}")

    return render_template("register.html")

# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        
        if not all([email, password]):
            flash("Please enter both email and password.", "danger")
            return render_template("login.html")

        try:
            cur = mysql.connection.cursor()
            cur.execute("SELECT * FROM users WHERE email = %s", (email,))
            user = cur.fetchone()
            cur.close()

            if user:
                # Check password directly against hash (standard authentication)
                if check_password_hash(user[2], password):
                    session["user_id"] = user[0]
                    session["user_email"] = user[1]
                    flash("Login successful!", "success")
                    return redirect(url_for("dashboard"))
                else:
                    flash("Invalid email or password.", "danger")
            else:
                flash("Invalid email or password.", "danger")
                
        except Exception as e:
            app.logger.error(f"Login error: {str(e)}")
            flash("An error occurred during login. Please try again.", "danger")

    return render_template("login.html")

# DASHBOARD
@app.route("/api/stats")
@login_required
def api_stats():
    user_id = session["user_id"]
    stats = {
        'passwords': 0,
        'notes': 0,
        'files': 0,
        'id_cards': 0,
        'files_bytes': 0
    }
    
    try:
        cur = mysql.connection.cursor()
        
        # Count passwords
        cur.execute("SELECT COUNT(*) FROM vault WHERE user_id = %s", (user_id,))
        stats['passwords'] = cur.fetchone()[0]
        
        # Count notes
        cur.execute("SELECT COUNT(*) FROM secure_notes WHERE user_id = %s", (user_id,))
        stats['notes'] = cur.fetchone()[0]
        
        # Count files
        cur.execute("SELECT COUNT(*) FROM secure_files WHERE user_id = %s", (user_id,))
        stats['files'] = cur.fetchone()[0]

        # Total file size
        cur.execute("SELECT COALESCE(SUM(file_size), 0) FROM secure_files WHERE user_id = %s", (user_id,))
        stats['files_bytes'] = cur.fetchone()[0]
        
        # Count ID cards
        cur.execute("SELECT COUNT(*) FROM identity_cards WHERE user_id = %s", (user_id,))
        stats['id_cards'] = cur.fetchone()[0]
        
        cur.close()
        
    except Exception as e:
        app.logger.error(f"Error fetching stats: {str(e)}")
    
    return jsonify(stats)

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", email=session["user_email"])

# PASSWORD MANAGEMENT
@app.route("/password_management")
@login_required
def password_management():
    return render_template("password_management.html")

# SECURE NOTES
@app.route("/secure_notes")
@login_required
def secure_notes():
    return render_template("secure_notes.html")

# FILE STORAGE
@app.route("/file_storage")
@login_required
def file_storage():
    return render_template("file_storage.html")

# ID CARDS
@app.route("/id_cards")
@login_required
def id_cards():
    return render_template("id_cards.html")

# LOGOUT
@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been successfully logged out.", "success")
    return redirect(url_for("login"))

# ADD PASSWORD
@app.route("/add", methods=["GET", "POST"])
@login_required
def add_password():
    if request.method == "POST":
        website = request.form.get("website", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        
        if not all([website, username, password]):
            flash("Please fill in all fields.", "danger")
            return render_template("add_password.html")
            
        try:
            # Encrypt the password before storing
            encrypted_pass = encrypt_password(password)
            user_id = session["user_id"]

            cur = mysql.connection.cursor()
            cur.execute(
                "INSERT INTO vault (user_id, website, username, password) VALUES (%s, %s, %s, %s)",
                (user_id, website, username, encrypted_pass)
            )
            mysql.connection.commit()
            cur.close()
            
            flash("Password saved successfully!", "success")
            return redirect(url_for("view_vault"))
            
        except Exception as e:
            mysql.connection.rollback()
            flash("An error occurred while saving the password. Please try again.", "danger")
            app.logger.error(f"Error saving password: {str(e)}")
    
    return render_template("add_password.html")

# VIEW VAULT (Show saved passwords)
@app.route("/vault")
@login_required
def view_vault():
    user_id = session["user_id"]

    try:
        cur = mysql.connection.cursor()
        cur.execute("""
            SELECT id, website, username, password 
            FROM vault 
            WHERE user_id = %s 
            ORDER BY website
        """, (user_id,))
        
        data = cur.fetchall()
        cur.close()

        # Decrypt passwords before sending to template
        credentials = []
        for row in data:
            try:
                decrypted_pass = decrypt_password(row[3])
                credentials.append((row[0], row[1], row[2], decrypted_pass))
            except Exception as e:
                app.logger.error(f"Error decrypting password for record {row[0]}: {str(e)}")
                credentials.append((row[0], row[1], row[2], "********"))

        return render_template("vault.html", credentials=credentials)
        
    except Exception as e:
        app.logger.error(f"Error accessing vault: {str(e)}")
        flash("An error occurred while accessing your vault. Please try again.", "danger")
        return redirect(url_for("dashboard"))

# DELETE PASSWORD
@app.route("/delete_password/<int:password_id>", methods=["POST"])
@login_required
def delete_password(password_id):
    try:
        user_id = session["user_id"]
        cur = mysql.connection.cursor()
        
        # Verify the password belongs to the logged-in user
        cur.execute("SELECT user_id FROM vault WHERE id = %s", (password_id,))
        result = cur.fetchone()
        
        if not result:
            flash("Password not found.", "danger")
        elif result[0] != user_id:
            flash("You don't have permission to delete this password.", "danger")
        else:
            cur.execute("DELETE FROM vault WHERE id = %s", (password_id,))
            mysql.connection.commit()
            flash("Deleted successfully", "success")
        
        cur.close()
    except Exception as e:
        mysql.connection.rollback()
        flash("An error occurred while deleting the password.", "danger")
        app.logger.error(f"Error deleting password: {str(e)}")
    
    return redirect(url_for("view_vault"))

# PASSWORD RESET

def generate_reset_token():
    """Generate a secure random token for password reset"""
    return secrets.token_urlsafe(32)

def send_reset_email(recipient, token):
    """Send password reset email with the reset token"""
    reset_url = url_for('reset_password', token=token, _external=True)
    
    subject = "Password Reset Request"
    body = f"""
    You have requested to reset your password.
    
    Please click the following link to reset your password:
    {reset_url}
    
    If you did not make this request, please ignore this email.
    """
    
    msg = MIMEMultipart()
    msg['From'] = app.config['MAIL_DEFAULT_SENDER']
    msg['To'] = recipient
    msg['Subject'] = subject
    msg.attach(MIMEText(body, 'plain'))
    
    try:
        with smtplib.SMTP(app.config['MAIL_SERVER'], app.config['MAIL_PORT']) as server:
            server.starttls()
            server.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
            server.send_message(msg)
        return True
    except Exception as e:
        app.logger.error(f"Error sending email: {str(e)}")
        return False

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        if not email:
            flash("Please enter your email address.", "danger")
            return render_template("forgot_password.html")
        
        try:
            cur = mysql.connection.cursor()
            cur.execute("SELECT id FROM users WHERE email = %s", (email,))
            user = cur.fetchone()
            
            if user:
                # Generate and store reset token
                token = generate_reset_token()
                expires_at = datetime.utcnow() + timedelta(hours=1)  # Token valid for 1 hour
                
                cur.execute(
                    "UPDATE users SET reset_token = %s, reset_token_expires = %s WHERE id = %s",
                    (token, expires_at, user[0])
                )
                mysql.connection.commit()
                
                # Send reset email
                if send_reset_email(email, token):
                    flash("Password reset link has been sent to your email.", "success")
                else:
                    flash("Failed to send reset email. Please try again later.", "danger")
            else:
                # Don't reveal if email exists for security
                flash("If an account exists with this email, a reset link has been sent.", "success")
                
            cur.close()
            return redirect(url_for("login"))
            
        except Exception as e:
            mysql.connection.rollback()
            app.logger.error(f"Password reset error: {str(e)}")
            flash("An error occurred. Please try again.", "danger")
    
    return render_template("forgot_password.html")

@app.route("/reset_password/<token>", methods=["GET", "POST"])
def reset_password(token):
    if request.method == "POST":
        password = request.form.get("password", "").strip()
        confirm_password = request.form.get("confirm_password", "").strip()
        
        if not all([password, confirm_password]):
            flash("Please fill in all fields.", "danger")
            return render_template("reset_password.html", token=token)
            
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("reset_password.html", token=token)
            
        try:
            cur = mysql.connection.cursor()
            cur.execute(
                "SELECT id FROM users WHERE reset_token = %s AND reset_token_expires > %s",
                (token, datetime.utcnow())
            )
            user = cur.fetchone()
            
            if not user:
                flash("Invalid or expired reset link. Please request a new one.", "danger")
                return redirect(url_for("forgot_password"))
                
            # Update password and clear reset token
            hashed_password = generate_password_hash(password)
            
            cur.execute(
                "UPDATE users SET password_hash = %s, reset_token = NULL, reset_token_expires = NULL WHERE id = %s",
                (hashed_password, user[0])
            )
            mysql.connection.commit()
            cur.close()
            
            flash("Your password has been reset successfully. Please log in.", "success")
            return redirect(url_for("login"))
            
        except Exception as e:
            mysql.connection.rollback()
            app.logger.error(f"Password reset error: {str(e)}")
            flash("An error occurred. Please try again.", "danger")
    
    # For GET request, verify the token is valid
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id FROM users WHERE reset_token = %s AND reset_token_expires > %s",
            (token, datetime.utcnow())
        )
        user = cur.fetchone()
        cur.close()
        
        if not user:
            flash("Invalid or expired reset link. Please request a new one.", "danger")
            return redirect(url_for("forgot_password"))
            
        return render_template("reset_password.html", token=token)
        
    except Exception as e:
        app.logger.error(f"Token verification error: {str(e)}")
        flash("An error occurred. Please try again.", "danger")
        return redirect(url_for("forgot_password"))

# SECURE NOTES

@app.route("/add_note", methods=["GET", "POST"])
@login_required
def add_note():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        
        if not title or not content:
            flash("Title and content are required.", "danger")
            return render_template("add_note.html")
            
        try:
            # Ensure table exists
            cur = mysql.connection.cursor()
            cur.execute("SHOW TABLES LIKE 'secure_notes'")
            table_exists = cur.fetchone()
            
            if not table_exists:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS secure_notes (
                        id INT AUTO_INCREMENT PRIMARY KEY,
                        user_id INT NOT NULL,
                        title VARCHAR(255) NOT NULL,
                        encrypted_content TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                        FOREIGN KEY (user_id) REFERENCES users(id),
                        INDEX idx_user_id (user_id)
                    )
                """)
                mysql.connection.commit()
            
            # Encrypt the note content
            encrypted_content = encrypt_password(content)
            user_id = session["user_id"]

            cur.execute(
                "INSERT INTO secure_notes (user_id, title, encrypted_content) VALUES (%s, %s, %s)",
                (user_id, title, encrypted_content)
            )
            mysql.connection.commit()
            cur.close()
            
            flash("Note saved successfully!", "success")
            return redirect(url_for("view_notes"))
            
        except Exception as e:
            mysql.connection.rollback()
            app.logger.error(f"Error saving note: {str(e)}")
            import traceback
            traceback.print_exc()
            flash("An error occurred while saving the note. Please try again.", "danger")
    
    return render_template("add_note.html")

@app.route("/view_notes")
@login_required
def view_notes():
    user_id = session["user_id"]

    try:
        cur = mysql.connection.cursor()
        
        # First check if table exists and get its structure
        cur.execute("SHOW TABLES LIKE 'secure_notes'")
        table_exists = cur.fetchone()
        
        if not table_exists:
            # Create the table if it doesn't exist
            cur.execute("""
                CREATE TABLE IF NOT EXISTS secure_notes (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT NOT NULL,
                    title VARCHAR(255) NOT NULL,
                    encrypted_content TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id),
                    INDEX idx_user_id (user_id)
                )
            """)
            mysql.connection.commit()
        
        # Now fetch the notes
        cur.execute("""
            SELECT id, title, encrypted_content, created_at, updated_at 
            FROM secure_notes 
            WHERE user_id = %s 
            ORDER BY updated_at DESC
        """, (user_id,))
        
        notes = cur.fetchall()
        cur.close()

        # Decrypt note contents before sending to template
        decrypted_notes = []
        for note in notes:
            try:
                decrypted_content = decrypt_password(note[2])
                decrypted_notes.append((note[0], note[1], decrypted_content, note[3], note[4]))
            except Exception as e:
                app.logger.error(f"Error decrypting note {note[0]}: {str(e)}")
                decrypted_notes.append((note[0], note[1], "********", note[3], note[4]))

        return render_template("view_notes.html", notes=decrypted_notes)
        
    except Exception as e:
        app.logger.error(f"Error accessing notes: {str(e)}")
        import traceback
        traceback.print_exc()
        flash("An error occurred while accessing your notes. Please try again.", "danger")
        return redirect(url_for("dashboard"))

@app.route("/edit_note/<int:note_id>", methods=["GET", "POST"])
@login_required
def edit_note(note_id):
    user_id = session["user_id"]
    
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        
        if not all([title, content]):
            flash("Please fill in all fields.", "danger")
            return redirect(url_for("edit_note", note_id=note_id))
            
        try:
            # Encrypt the updated content
            encrypted_content = encrypt_password(content)
            
            cur = mysql.connection.cursor()
            cur.execute(
                "UPDATE secure_notes SET title = %s, encrypted_content = %s WHERE id = %s AND user_id = %s",
                (title, encrypted_content, note_id, user_id)
            )
            mysql.connection.commit()
            cur.close()
            
            flash("Note updated successfully!", "success")
            return redirect(url_for("view_notes"))
            
        except Exception as e:
            mysql.connection.rollback()
            flash("An error occurred while updating the note. Please try again.", "danger")
            app.logger.error(f"Error updating note: {str(e)}")
    
    # GET request - show edit form
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT id, title, encrypted_content FROM secure_notes WHERE id = %s AND user_id = %s",
            (note_id, user_id)
        )
        note = cur.fetchone()
        cur.close()
        
        if not note:
            flash("Note not found.", "danger")
            return redirect(url_for("view_notes"))
            
        # Decrypt content for editing
        decrypted_content = decrypt_password(note[2])
        return render_template("edit_note.html", note=(note[0], note[1], decrypted_content))
        
    except Exception as e:
        app.logger.error(f"Error loading note for editing: {str(e)}")
        flash("An error occurred while loading the note. Please try again.", "danger")
        return redirect(url_for("view_notes"))

@app.route("/delete_note/<int:note_id>", methods=["POST"])
@login_required
def delete_note(note_id):
    try:
        user_id = session["user_id"]
        cur = mysql.connection.cursor()
        
        # Verify the note belongs to the logged-in user
        cur.execute("SELECT user_id FROM secure_notes WHERE id = %s", (note_id,))
        result = cur.fetchone()
        
        if not result:
            flash("Note not found.", "danger")
        elif result[0] != user_id:
            flash("You don't have permission to delete this note.", "danger")
        else:
            cur.execute("DELETE FROM secure_notes WHERE id = %s", (note_id,))
            mysql.connection.commit()
            flash("Deleted successfully", "success")
        
        cur.close()
    except Exception as e:
        mysql.connection.rollback()
        flash("An error occurred while deleting the note.", "danger")
        app.logger.error(f"Error deleting note: {str(e)}")
    
    return redirect(url_for("view_notes"))

# SECURE FILES

@app.route("/upload_file", methods=["GET", "POST"])
@login_required
def upload_file():
    if request.method == "POST":
        # Check if file part exists in request
        if 'file' not in request.files:
            flash("No file selected.", "danger")
            return render_template("upload_file.html", allowed_extensions=ALLOWED_EXTENSIONS)
        
        file = request.files['file']
        
        # Check if file was selected
        if file.filename == '':
            flash("No file selected.", "danger")
            return render_template("upload_file.html", allowed_extensions=ALLOWED_EXTENSIONS)
        
        # Check file type
        if not allowed_file(file.filename):
            flash("File type not allowed. Please upload: " + ", ".join(sorted(ALLOWED_EXTENSIONS)), "danger")
            return render_template("upload_file.html", allowed_extensions=ALLOWED_EXTENSIONS)
        
        try:
            # Read file data
            file_data = file.read()
            
            # Convert to hex and encrypt
            file_hex = file_data.hex()
            encrypted_data = encrypt_password(file_hex)
            
            # Generate unique filename
            unique_filename = str(uuid.uuid4()) + "_" + file.filename
            user_id = session["user_id"]
            title = request.form.get("title", "").strip()
            
            # Insert into database
            cur = mysql.connection.cursor()
            try:
                cur.execute(
                    """INSERT INTO secure_files 
                       (user_id, filename, original_filename, file_type, file_size, encrypted_data, title) 
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (user_id, unique_filename, file.filename, file.content_type,
                     len(file_data), encrypted_data, title)
                )
            except Exception:
                cur.execute(
                    """INSERT INTO secure_files 
                       (user_id, filename, original_filename, file_type, file_size, encrypted_data) 
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (user_id, unique_filename, file.filename, file.content_type,
                     len(file_data), encrypted_data)
                )
            mysql.connection.commit()
            cur.close()
            
            flash(f"File '{file.filename}' uploaded successfully!", "success")
            return redirect(url_for("view_files"))
            
        except Exception as e:
            mysql.connection.rollback()
            flash("An error occurred while uploading the file. Please try again.", "danger")
            app.logger.error(f"Error uploading file: {str(e)}")
    
    return render_template("upload_file.html", allowed_extensions=ALLOWED_EXTENSIONS)

@app.route("/view_files")
@login_required
def view_files():
    user_id = session["user_id"]
    
    try:
        cur = mysql.connection.cursor()
        try:
            cur.execute("""
                SELECT id, filename, original_filename, file_type, file_size, created_at, title
                FROM secure_files 
                WHERE user_id = %s 
                ORDER BY created_at DESC
            """, (user_id,))
        except Exception:
            cur.execute("""
                SELECT id, filename, original_filename, file_type, file_size, created_at 
                FROM secure_files 
                WHERE user_id = %s 
                ORDER BY created_at DESC
            """, (user_id,))
        
        files = cur.fetchall()
        cur.close()
        
        # Calculate total storage used
        total_size = sum(file[4] for file in files) if files else 0
        
        return render_template("view_files.html", files=files, total_size=total_size, get_file_icon=get_file_icon)
        
    except Exception as e:
        app.logger.error(f"Error accessing files: {str(e)}")
        flash("An error occurred while accessing your files. Please try again.", "danger")
        return redirect(url_for("dashboard"))

@app.route("/download_file/<int:file_id>")
@login_required
def download_file(file_id):
    user_id = session["user_id"]
    
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT original_filename, file_type, encrypted_data FROM secure_files WHERE id = %s AND user_id = %s",
            (file_id, user_id)
        )
        file_record = cur.fetchone()
        cur.close()
        
        if not file_record:
            flash("File not found.", "danger")
            return redirect(url_for("view_files"))
        
        # Decrypt the file data
        decrypted_hex = decrypt_password(file_record[2])
        file_data = bytes.fromhex(decrypted_hex)
        
        return send_file(
            io.BytesIO(file_data),
            mimetype=file_record[1],
            as_attachment=True,
            download_name=file_record[0]
        )
        
    except Exception as e:
        app.logger.error(f"Error downloading file: {str(e)}")
        flash("An error occurred while downloading the file.", "danger")
        return redirect(url_for("view_files"))

@app.route("/delete_file/<int:file_id>", methods=["POST"])
@login_required
def delete_file(file_id):
    try:
        user_id = session["user_id"]
        cur = mysql.connection.cursor()
        
        # Verify the file belongs to the logged-in user
        cur.execute("SELECT user_id FROM secure_files WHERE id = %s", (file_id,))
        result = cur.fetchone()
        
        if not result:
            flash("File not found.", "danger")
        elif result[0] != user_id:
            flash("You don't have permission to delete this file.", "danger")
        else:
            cur.execute("DELETE FROM secure_files WHERE id = %s", (file_id,))
            mysql.connection.commit()
            flash("Deleted successfully", "success")
        
        cur.close()
    except Exception as e:
        mysql.connection.rollback()
        flash("An error occurred while deleting the file.", "danger")
        app.logger.error(f"Error deleting file: {str(e)}")
    
    return redirect(url_for("view_files"))

@app.route("/preview_file/<int:file_id>")
@login_required
def preview_file(file_id):
    """Preview file (especially for images)"""
    user_id = session["user_id"]
    
    try:
        cur = mysql.connection.cursor()
        cur.execute(
            "SELECT original_filename, file_type, encrypted_data FROM secure_files WHERE id = %s AND user_id = %s",
            (file_id, user_id)
        )
        file_record = cur.fetchone()
        cur.close()
        
        if not file_record:
            flash("File not found.", "danger")
            return redirect(url_for("view_files"))
        
        # Decrypt the file data
        decrypted_hex = decrypt_password(file_record[2])
        file_data = bytes.fromhex(decrypted_hex)
        
        return send_file(
            io.BytesIO(file_data),
            mimetype=file_record[1],
            as_attachment=False
        )
        
    except Exception as e:
        app.logger.error(f"Error previewing file: {str(e)}")
        flash("An error occurred while previewing the file.", "danger")
        return redirect(url_for("view_files"))

# IDENTITY CARDS

@app.route("/test_add")
@login_required
def test_add():
    """Simple test to check database connection and table structure"""
    try:
        user_id = session["user_id"]
        cur = mysql.connection.cursor()
        
        # Test basic connection
        cur.execute("SELECT 1")
        result = cur.fetchone()
        print(f"DEBUG: Database connection test: {result}")
        
        # Test table structure
        cur.execute("DESCRIBE identity_cards")
        columns = cur.fetchall()
        print(f"DEBUG: Table columns: {[col[0] for col in columns]}")
        
        # Test simple insert
        try:
            cur.execute(
                """INSERT INTO identity_cards 
                   (user_id, card_type, card_name, card_number, issue_date, expiry_date, 
                    issuing_authority, encrypted_notes) 
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (user_id, 'test', 'Test Card', '12345', '2024-01-01', '2025-01-01', 
                 'Test Authority', encrypt_password('test notes'))
            )
            mysql.connection.commit()
            print("DEBUG: Test insert successful")
            
            # Clean up test record
            cur.execute("DELETE FROM identity_cards WHERE card_name = %s", ('Test Card',))
            mysql.connection.commit()
            print("DEBUG: Test cleanup successful")
            
            cur.close()
            return "Database test passed! Check console for details."
            
        except Exception as e:
            print(f"DEBUG: Insert test failed: {e}")
            import traceback
            print(f"DEBUG: Traceback: {traceback.format_exc()}")
            cur.close()
            return f"Insert test failed: {e}"
            
    except Exception as e:
        print(f"DEBUG: Test error: {e}")
        return f"Test error: {e}"

@app.route("/add_identity_card", methods=["GET", "POST"])
@login_required
def add_identity_card():
    if request.method == "POST":
        try:
            print("DEBUG: Add identity card POST request received")
            
            # Get form data
            card_type = request.form.get("card_type")
            card_name = request.form.get("card_name")
            card_number = request.form.get("card_number", "")
            issue_date = request.form.get("issue_date", "")
            expiry_date = request.form.get("expiry_date", "")
            issuing_authority = request.form.get("issuing_authority", "")
            notes = request.form.get("notes", "")

            issue_date = issue_date or None
            expiry_date = expiry_date or None

            encrypted_card_number = encrypt_password(card_number) if card_number else ""
            encrypted_notes = encrypt_password(notes) if notes else ""
            
            print(f"DEBUG: Form data received:")
            print(f"  - card_type: '{card_type}'")
            print(f"  - card_name: '{card_name}'")
            
            # Validate required fields
            if not card_type or not card_name:
                print("DEBUG: Missing required fields")
                flash("Card type and name are required.", "danger")
                return render_template("add_identity_card.html")
            
            user_id = session["user_id"]
            print(f"DEBUG: User ID: {user_id}")
            
            cur = mysql.connection.cursor()
            
            # Try different insert strategies based on available columns
            success = False
            
            # Strategy 1: Insert with encrypted_card_number column
            try:
                print("DEBUG: Trying Strategy 1: With encrypted_card_number")
                cur.execute(
                    """INSERT INTO identity_cards 
                       (user_id, card_type, card_name, card_number, issue_date, expiry_date, 
                        issuing_authority, encrypted_notes, encrypted_card_number) 
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (user_id, card_type, card_name, "", issue_date, expiry_date,
                     issuing_authority, encrypted_notes, encrypted_card_number)
                )
                print("DEBUG: Strategy 1 successful")
                success = True
                
            except Exception as e1:
                print(f"DEBUG: Strategy 1 failed: {e1}")
                
                # Strategy 2: Insert without encrypted_card_number column (store ciphertext in card_number)
                try:
                    print("DEBUG: Trying Strategy 2: Without encrypted_card_number")
                    cur.execute(
                        """INSERT INTO identity_cards 
                           (user_id, card_type, card_name, card_number, issue_date, expiry_date, 
                            issuing_authority, encrypted_notes) 
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                        (user_id, card_type, card_name, encrypted_card_number, issue_date, expiry_date,
                         issuing_authority, encrypted_notes)
                    )
                    print("DEBUG: Strategy 2 successful")
                    success = True
                    
                except Exception as e2:
                    print(f"DEBUG: Strategy 2 failed: {e2}")
                    
                    # Strategy 3: Minimal insert
                    try:
                        print("DEBUG: Trying Strategy 3: Minimal insert")
                        cur.execute(
                            """INSERT INTO identity_cards 
                               (user_id, card_type, card_name) 
                               VALUES (%s, %s, %s)""",
                            (user_id, card_type, card_name)
                        )
                        print("DEBUG: Strategy 3 successful")
                        success = True
                        
                    except Exception as e3:
                        print(f"DEBUG: Strategy 3 failed: {e3}")
                        raise e3
            
            if success:
                mysql.connection.commit()
                cur.close()
                flash(f"Identity card '{card_name}' added successfully!", "success")
                return redirect(url_for("view_identity_cards"))
            else:
                raise Exception("All insert strategies failed")
            
        except Exception as e:
            mysql.connection.rollback()
            print(f"DEBUG: Add identity card error: {e}")
            import traceback
            print(f"DEBUG: Full traceback: {traceback.format_exc()}")
            flash("An error occurred while adding the identity card. Please try again.", "danger")
            app.logger.error(f"Error adding identity card: {str(e)}")
    
    return render_template("add_identity_card.html")

@app.route("/debug_cards")
@login_required
def debug_cards():
    user_id = session["user_id"]
    
    try:
        cur = mysql.connection.cursor()
        
        # Check table structure
        cur.execute("DESCRIBE identity_cards")
        columns = cur.fetchall()
        print(f"DEBUG: Table columns: {[col[0] for col in columns]}")
        
        # Try basic query
        cur.execute("""
            SELECT id, card_type, card_name, card_number, issue_date, expiry_date, 
                   issuing_authority, created_at, updated_at
            FROM identity_cards 
            WHERE user_id = %s 
            ORDER BY card_name ASC
        """, (user_id,))
        cards = cur.fetchall()
        
        print(f"DEBUG: Found {len(cards)} cards")
        for i, card in enumerate(cards):
            print(f"DEBUG: Card {i}: length={len(card)}, data={card}")
        
        cur.close()
        
        return f"Debug: Found {len(cards)} cards. Check console for details."
        
    except Exception as e:
        print(f"DEBUG: Debug error: {e}")
        return f"Error: {e}"

@app.route("/view_identity_cards")
@login_required
def view_identity_cards():
    user_id = session["user_id"]
    
    try:
        print(f"DEBUG: Viewing identity cards for user {user_id}")
        cur = mysql.connection.cursor()
        
        # Use the simplest possible query - just get what we know exists
        cur.execute("SELECT * FROM identity_cards WHERE user_id = %s", (user_id,))
        cards = cur.fetchall()
        
        cur.close()
        
        print(f"DEBUG: Found {len(cards)} cards")
        for i, card in enumerate(cards):
            print(f"DEBUG: Card {i}: length={len(card)}, first 3 items={card[:3] if len(card) >= 3 else card}")
        
        return render_template("view_identity_cards.html", cards=cards)
        
    except Exception as e:
        print(f"DEBUG: View identity cards error: {e}")
        import traceback
        print(f"DEBUG: Traceback: {traceback.format_exc()}")
        flash("An error occurred while accessing your identity cards. Please try again.", "danger")
        return redirect(url_for("dashboard"))

@app.route("/edit_identity_card/<int:card_id>", methods=["GET", "POST"])
@login_required
def edit_identity_card(card_id):
    user_id = session["user_id"]
    
    try:
        print(f"DEBUG: Edit identity card {card_id} for user {user_id}")
        cur = mysql.connection.cursor()
        
        if request.method == "POST":
            print("DEBUG: Processing POST request")
            
            card_type = request.form.get("card_type")
            card_name = request.form.get("card_name")
            card_number = request.form.get("card_number", "")
            issue_date = request.form.get("issue_date", "")
            expiry_date = request.form.get("expiry_date", "")
            issuing_authority = request.form.get("issuing_authority", "")
            notes = request.form.get("notes", "")

            issue_date = issue_date or None
            expiry_date = expiry_date or None
            
            print(f"DEBUG: Form data - Type: {card_type}, Name: {card_name}")
            
            # Validate required fields
            if not card_type or not card_name:
                print("DEBUG: Missing required fields")
                flash("Card type and name are required.", "danger")
                return redirect(url_for('edit_identity_card', card_id=card_id))
            
            # Encrypt sensitive data
            encrypted_card_number = encrypt_password(card_number) if card_number else ""
            encrypted_notes = encrypt_password(notes) if notes else ""
            
            # Try different update strategies
            success = False
            
            # Strategy 1: Update with encrypted_card_number column
            try:
                print("DEBUG: Trying Strategy 1: Update with encrypted_card_number")
                cur.execute(
                    """UPDATE identity_cards 
                       SET card_type = %s, card_name = %s, card_number = %s, encrypted_card_number = %s, 
                           issue_date = %s, expiry_date = %s, issuing_authority = %s, encrypted_notes = %s
                       WHERE id = %s AND user_id = %s""",
                    (card_type, card_name, "", encrypted_card_number, issue_date, expiry_date,
                     issuing_authority, encrypted_notes, card_id, user_id)
                )
                print("DEBUG: Strategy 1 successful")
                success = True
                
            except Exception as e1:
                print(f"DEBUG: Strategy 1 failed: {e1}")
                
                # Strategy 2: Update without encrypted_card_number column (store ciphertext in card_number)
                try:
                    print("DEBUG: Trying Strategy 2: Update without encrypted_card_number")
                    cur.execute(
                        """UPDATE identity_cards 
                           SET card_type = %s, card_name = %s, card_number = %s, 
                               issue_date = %s, expiry_date = %s, issuing_authority = %s, encrypted_notes = %s
                           WHERE id = %s AND user_id = %s""",
                        (card_type, card_name, encrypted_card_number, issue_date, expiry_date,
                         issuing_authority, encrypted_notes, card_id, user_id)
                    )
                    print("DEBUG: Strategy 2 successful")
                    success = True
                    
                except Exception as e2:
                    print(f"DEBUG: Strategy 2 failed: {e2}")
                    
                    # Strategy 3: Update without encrypted columns
                    try:
                        print("DEBUG: Trying Strategy 3: Update without encrypted columns")
                        cur.execute(
                            """UPDATE identity_cards 
                               SET card_type = %s, card_name = %s, card_number = %s, issue_date = %s, expiry_date = %s, 
                                   issuing_authority = %s
                               WHERE id = %s AND user_id = %s""",
                            (card_type, card_name, card_number, issue_date, expiry_date, 
                             issuing_authority, card_id, user_id)
                        )
                        print("DEBUG: Strategy 3 successful")
                        success = True
                        
                    except Exception as e3:
                        print(f"DEBUG: Strategy 3 failed: {e3}")
                        
                        # Strategy 4: Minimal update
                        try:
                            print("DEBUG: Trying Strategy 4: Minimal update")
                            cur.execute(
                                """UPDATE identity_cards 
                                   SET card_type = %s, card_name = %s
                                   WHERE id = %s AND user_id = %s""",
                                (card_type, card_name, card_id, user_id)
                            )
                            print("DEBUG: Strategy 4 successful")
                            success = True
                            
                        except Exception as e4:
                            print(f"DEBUG: Strategy 4 failed: {e4}")
                            raise e4
            
            if success:
                mysql.connection.commit()
                cur.close()
                flash("Identity card updated successfully!", "success")
                return redirect(url_for("view_identity_cards"))
            else:
                raise Exception("All update strategies failed")
        
        # GET request - fetch card details
        print("DEBUG: Processing GET request")
        cur.execute("SELECT * FROM identity_cards WHERE id = %s AND user_id = %s", (card_id, user_id))
        card = cur.fetchone()
        
        # Debug: Show table structure
        cur.execute("DESCRIBE identity_cards")
        columns = cur.fetchall()
        column_index = {col[0]: i for i, col in enumerate(columns)}
        print("DEBUG: Table structure:")
        for i, col in enumerate(columns):
            print(f"  {i}: {col[0]} - {col[1]}")
        
        cur.close()
        
        if not card:
            print("DEBUG: Card not found")
            flash("Identity card not found.", "danger")
            return redirect(url_for("view_identity_cards"))
        
        print(f"DEBUG: Card data length: {len(card)}")
        for i, value in enumerate(card):
            print(f"  Column {i}: {str(value)[:100] if value else 'None'}")
        
        # Create card_data dictionary with safe access and decryption
        card_data = {
            'id': card[0] if len(card) > 0 else 0,
            'card_type': '',
            'card_name': '',
            'card_number': '',
            'issue_date': '',
            'expiry_date': '',
            'issuing_authority': '',
            'notes': ''
        }
        
        print(f"DEBUG: Starting field mapping for {len(card)} columns")
        
        def _get(col_name, default=None):
            idx = column_index.get(col_name)
            if idx is None or idx >= len(card):
                return default
            return card[idx]

        card_data['card_type'] = _get('card_type', '') or ''
        card_data['card_name'] = _get('card_name', '') or ''
        card_data['issue_date'] = _get('issue_date', '') or ''
        card_data['expiry_date'] = _get('expiry_date', '') or ''
        card_data['issuing_authority'] = _get('issuing_authority', '') or ''

        encrypted_number_value = _get('encrypted_card_number', '')
        plain_number_value = _get('card_number', '')
        number_to_decrypt = encrypted_number_value or plain_number_value
        if number_to_decrypt:
            try:
                card_data['card_number'] = decrypt_password(number_to_decrypt)
            except Exception:
                card_data['card_number'] = number_to_decrypt

        encrypted_notes_value = _get('encrypted_notes', '')
        if encrypted_notes_value:
            try:
                card_data['notes'] = decrypt_password(encrypted_notes_value)
            except Exception:
                card_data['notes'] = encrypted_notes_value
        
        print(f"DEBUG: Final card data: {card_data}")
        return render_template("edit_identity_card.html", card=card_data)
        
    except Exception as e:
        mysql.connection.rollback()
        print(f"DEBUG: Edit identity card error: {e}")
        import traceback
        print(f"DEBUG: Traceback: {traceback.format_exc()}")
        flash("An error occurred while editing the identity card.", "danger")
        return redirect(url_for("view_identity_cards"))

@app.route("/delete_identity_card/<int:card_id>", methods=["POST"])
@login_required
def delete_identity_card(card_id):
    try:
        user_id = session["user_id"]
        cur = mysql.connection.cursor()
        
        # Verify the card belongs to the logged-in user
        cur.execute("SELECT user_id FROM identity_cards WHERE id = %s", (card_id,))
        result = cur.fetchone()
        
        if not result:
            flash("Identity card not found.", "danger")
        elif result[0] != user_id:
            flash("You don't have permission to delete this identity card.", "danger")
        else:
            cur.execute("DELETE FROM identity_cards WHERE id = %s", (card_id,))
            mysql.connection.commit()
            flash("Identity card deleted successfully.", "success")
        
        cur.close()
    except Exception as e:
        mysql.connection.rollback()
        flash("An error occurred while deleting the identity card.", "danger")
        app.logger.error(f"Error deleting identity card: {str(e)}")
    
    return redirect(url_for("view_identity_cards"))

# ERROR HANDLERS
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_server_error(e):
    return render_template('500.html'), 500

# ALWAYS LAST
if __name__ == "__main__":
    app.run(debug=True)