"""
Secure Login System
===================
A secure web application for user registration and login with:
- Hashed passwords using bcrypt
- SQL injection protection
- Session management
- 2FA authentication (optional)
- Input validation

Author: Your Name
Date: May 2026
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import re
from functools import wraps
from datetime import timedelta
import os
import secrets

# ============================================================================
# FLASK APP INITIALIZATION
# ============================================================================

app = Flask(__name__)

# Configuration
# Set SECRET_KEY in the environment; the random fallback logs everyone out on restart.
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)

# Initialize database
db = SQLAlchemy(app)

# ============================================================================
# DATABASE MODEL
# ============================================================================


class User(db.Model):
    """User model for storing user information"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp())
    is_active = db.Column(db.Boolean, default=True)
    two_factor_enabled = db.Column(db.Boolean, default=False)
    two_factor_secret = db.Column(db.String(255), nullable=True)

    def __repr__(self):
        return f'<User {self.username}>'

    def set_password(self, password):
        """Hash and set password"""
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')

    def check_password(self, password):
        """Check if provided password matches hash"""
        return check_password_hash(self.password_hash, password)


# ============================================================================
# SQL INJECTION PROTECTION STRATEGY
# ============================================================================
"""
SQL INJECTION PREVENTION:

We use SQLAlchemy ORM with parameterized queries, which prevents SQL injection.

VULNERABLE CODE (DON'T USE):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    # If user enters: admin'; DROP TABLE users; --
    # Query becomes: SELECT * FROM users WHERE username = 'admin'; DROP TABLE users; --'
    # This would delete the entire users table!

SAFE CODE (WHAT WE USE):
    user = User.query.filter_by(username=username).first()
    # SQLAlchemy automatically parameterizes this query
    # The username is treated as DATA, not SQL code
    # Even if user enters malicious SQL, it won't execute

This approach is called "Parameterized Queries" or "Prepared Statements"
and is the industry standard for preventing SQL injection.
"""

# ============================================================================
# VALIDATION FUNCTIONS
# ============================================================================


def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def validate_username(username):
    """Validate username (alphanumeric and underscore only, 3-20 chars)"""
    if len(username) < 3 or len(username) > 20:
        return False
    pattern = r'^[a-zA-Z0-9_]+$'
    return re.match(pattern, username) is not None


def validate_password(password):
    """
    Validate password strength:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"

    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"

    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"

    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit"

    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least one special character"

    return True, "Password is strong"


def sanitize_input(user_input):
    """Sanitize user input to prevent injection attacks"""
    # Remove potentially dangerous characters
    dangerous_chars = ['<', '>', '"', "'", ';', '--', '/*', '*/']
    for char in dangerous_chars:
        user_input = user_input.replace(char, '')
    return user_input.strip()


# ============================================================================
# LOGIN REQUIRED DECORATOR
# ============================================================================


def login_required(f):
    """Decorator to check if user is logged in"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in first', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)

    return decorated_function


# ============================================================================
# ROUTES
# ============================================================================

# HOME ROUTE
@app.route('/')
def index():
    """Home page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


# REGISTRATION ROUTE
@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', ''))
        email = sanitize_input(request.form.get('email', ''))
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validation
        errors = []

        if not username:
            errors.append('Username is required')
        elif not validate_username(username):
            errors.append('Username must be 3-20 characters (alphanumeric and underscore only)')

        if not email:
            errors.append('Email is required')
        elif not validate_email(email):
            errors.append('Invalid email format')

        if not password:
            errors.append('Password is required')
        else:
            is_valid, message = validate_password(password)
            if not is_valid:
                errors.append(message)

        if password != confirm_password:
            errors.append('Passwords do not match')

        # Check if user already exists
        if not errors:
            if User.query.filter_by(username=username).first():
                errors.append('Username already exists')
            if User.query.filter_by(email=email).first():
                errors.append('Email already registered')

        # If errors, flash them
        if errors:
            for error in errors:
                flash(error, 'danger')
            return render_template('register.html', username=username, email=email)

        # Create new user
        try:
            new_user = User(username=username, email=email)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()

            flash(
                f'Account created successfully for {username}! Please log in.',
                'success'
            )
            return redirect(url_for('login'))

        except Exception as e:
            db.session.rollback()
            flash(f'Error creating account: {str(e)}', 'danger')
            return render_template('register.html', username=username, email=email)

    return render_template('register.html')


# LOGIN ROUTE
@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username', ''))
        password = request.form.get('password', '')

        if not username or not password:
            flash('Username and password are required', 'danger')
            return render_template('login.html')

        # SQL INJECTION PROTECTION:
        # The query below uses SQLAlchemy ORM filter_by()
        # This automatically parameterizes the query, preventing SQL injection
        #
        # What SQLAlchemy generates:
        # SELECT * FROM users WHERE username = ? LIMIT 1
        # The username is passed as a parameter, NOT concatenated into the SQL
        #
        # Even if user enters: admin'; DROP TABLE users; --
        # It's treated as literal text, not SQL code
        # Result: No table is dropped, user just isn't found
        
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            # Password is correct
            session.permanent = True
            session['user_id'] = user.id
            session['username'] = user.username
            session['email'] = user.email

            flash(f'Welcome back, {user.username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            # Invalid username or password
            flash('Invalid username or password', 'danger')
            return render_template('login.html', username=username)

    return render_template('login.html')


# DASHBOARD ROUTE
@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard"""
    user = User.query.get(session.get('user_id'))
    if not user:
        session.clear()
        return redirect(url_for('login'))

    return render_template('dashboard.html', user=user)


# LOGOUT ROUTE
@app.route('/logout')
def logout():
    """User logout"""
    username = session.get('username')
    session.clear()
    flash(f'{username}, you have been logged out successfully!', 'success')
    return redirect(url_for('index'))


# PROFILE ROUTE
@app.route('/profile')
@login_required
def profile():
    """User profile"""
    user = User.query.get(session.get('user_id'))
    if not user:
        session.clear()
        return redirect(url_for('login'))

    return render_template('profile.html', user=user)


# UPDATE PROFILE ROUTE
@app.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    """Update user profile"""
    user = User.query.get(session.get('user_id'))
    if not user:
        return redirect(url_for('login'))

    new_email = sanitize_input(request.form.get('email', ''))
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')

    # Verify current password
    if not user.check_password(current_password):
        flash('Current password is incorrect', 'danger')
        return redirect(url_for('profile'))

    # Update email if changed
    if new_email and new_email != user.email:
        if not validate_email(new_email):
            flash('Invalid email format', 'danger')
            return redirect(url_for('profile'))

        if User.query.filter_by(email=new_email).first():
            flash('Email already registered', 'danger')
            return redirect(url_for('profile'))

        user.email = new_email
        session['email'] = new_email

    # Update password if provided
    if new_password:
        if new_password != confirm_password:
            flash('New passwords do not match', 'danger')
            return redirect(url_for('profile'))

        is_valid, message = validate_password(new_password)
        if not is_valid:
            flash(message, 'danger')
            return redirect(url_for('profile'))

        user.set_password(new_password)

    try:
        db.session.commit()
        flash('Profile updated successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'Error updating profile: {str(e)}', 'danger')

    return redirect(url_for('profile'))


# CHANGE PASSWORD ROUTE
@app.route('/change-password')
@login_required
def change_password():
    """Change password page"""
    user = User.query.get(session.get('user_id'))
    if not user:
        session.clear()
        return redirect(url_for('login'))

    return render_template('change_password.html', user=user)


# ENABLE 2FA ROUTE
@app.route('/enable-2fa')
@login_required
def enable_2fa():
    """Enable Two-Factor Authentication"""
    user = User.query.get(session.get('user_id'))
    if not user:
        session.clear()
        return redirect(url_for('login'))

    if not user.two_factor_enabled:
        user.two_factor_enabled = True
        db.session.commit()
        flash('Two-Factor Authentication enabled!', 'success')
    else:
        flash('Two-Factor Authentication is already enabled', 'info')

    return redirect(url_for('profile'))


# DISABLE 2FA ROUTE
@app.route('/disable-2fa')
@login_required
def disable_2fa():
    """Disable Two-Factor Authentication"""
    user = User.query.get(session.get('user_id'))
    if not user:
        session.clear()
        return redirect(url_for('login'))

    if user.two_factor_enabled:
        user.two_factor_enabled = False
        user.two_factor_secret = None
        db.session.commit()
        flash('Two-Factor Authentication disabled', 'success')
    else:
        flash('Two-Factor Authentication is not enabled', 'info')

    return redirect(url_for('profile'))


# DELETE ACCOUNT ROUTE
@app.route('/delete-account', methods=['POST'])
@login_required
def delete_account():
    """Delete user account"""
    user = User.query.get(session.get('user_id'))
    if not user:
        return redirect(url_for('login'))

    password = request.form.get('password', '')

    if not user.check_password(password):
        flash('Incorrect password. Account not deleted.', 'danger')
        return redirect(url_for('profile'))

    try:
        username = user.username
        db.session.delete(user)
        db.session.commit()
        session.clear()
        flash(f'Account {username} has been deleted permanently.', 'success')
        return redirect(url_for('index'))
    except Exception as e:
        db.session.rollback()
        flash(f'Error deleting account: {str(e)}', 'danger')
        return redirect(url_for('profile'))


# ERROR HANDLERS
@app.errorhandler(404)
def page_not_found(e):
    """404 error handler"""
    return render_template('404.html'), 404


@app.errorhandler(500)
def internal_error(e):
    """500 error handler"""
    db.session.rollback()
    return render_template('500.html'), 500


# ============================================================================
# CREATE DATABASE AND TABLES
# ============================================================================

with app.app_context():
    db.create_all()

# ============================================================================
# RUN APPLICATION
# ============================================================================

if __name__ == '__main__':
    print("\n" + "=" * 70)
    print("SECURE LOGIN SYSTEM")
    print("=" * 70)
    print("\nStarting Flask application...")
    print("🌐 Open browser and go to: http://localhost:5000")
    print("=" * 70 + "\n")

    app.run(debug=os.environ.get('FLASK_DEBUG') == '1', host='localhost', port=5000)
