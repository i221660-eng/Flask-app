from flask import Flask, render_template, request, redirect, url_for, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm, CSRFProtect
from flask_bcrypt import Bcrypt
from wtforms import StringField, EmailField, TextAreaField, SubmitField
from wtforms.validators import DataRequired, Email, Length, ValidationError
import os
import re

app = Flask(__name__)

# Security Configuration
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Database Configuration
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'lab6.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize extensions
db = SQLAlchemy(app)
csrf = CSRFProtect(app)
bcrypt = Bcrypt(app)

# Custom Validators for Security
def validate_no_sql_injection(form, field):
    """Custom validator to prevent SQL injection attempts"""
    sql_keywords = ['select', 'insert', 'update', 'delete', 'drop', 'create', 'alter', 'union', 'or', 'and']
    field_lower = field.data.lower() if field.data else ''
    for keyword in sql_keywords:
        if keyword in field_lower:
            raise ValidationError(f'Input contains potentially dangerous content: {keyword}')

def validate_no_xss(form, field):
    """Custom validator to prevent XSS attempts"""
    dangerous_patterns = ['<script', '</script', 'javascript:', 'onload=', 'onerror=', 'onclick=']
    field_data = field.data if field.data else ''
    for pattern in dangerous_patterns:
        if pattern.lower() in field_data.lower():
            raise ValidationError('Input contains potentially dangerous content')

# Secure Forms with WTForms
class ContactForm(FlaskForm):
    name = StringField('Name', validators=[
        DataRequired(message='Name is required'),
        Length(min=2, max=100, message='Name must be between 2 and 100 characters'),
        validate_no_sql_injection,
        validate_no_xss
    ])
    email = EmailField('Email', validators=[
        Email(message='Please enter a valid email address'),
        Length(max=120, message='Email must be less than 120 characters'),
        validate_no_sql_injection,
        validate_no_xss
    ])
    phone = StringField('Phone', validators=[
        Length(max=20, message='Phone must be less than 20 characters'),
        validate_no_sql_injection,
        validate_no_xss
    ])
    password = StringField('Password', validators=[
        DataRequired(message='Password is required'),
        Length(min=8, message='Password must be at least 8 characters long')
    ])
    submit = SubmitField('Submit')

# Model with Secure Password Storage
class Contact(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120))
    phone = db.Column(db.String(20))
    password_hash = db.Column(db.String(128))
    
    def set_password(self, password):
        """Hash and store password securely"""
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    def check_password(self, password):
        """Check if provided password matches the hash"""
        return bcrypt.check_password_hash(self.password_hash, password)

# Create + Read with Secure Forms and Parameterized Queries
@app.route('/', methods=['GET', 'POST'])
def index():
    form = ContactForm()
    if form.validate_on_submit():
        try:
            # Using parameterized queries through SQLAlchemy ORM (prevents SQL injection)
            new_contact = Contact(
                name=form.name.data,
                email=form.email.data,
                phone=form.phone.data
            )
            new_contact.set_password(form.password.data)  # Secure password hashing
            db.session.add(new_contact)
            db.session.commit()
            flash('Contact added successfully!', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            db.session.rollback()
            flash('Error adding contact. Please try again.', 'error')
    
    # Using parameterized queries for reading data
    contacts = Contact.query.all()
    return render_template('index.html', contacts=contacts, form=form)

# Update with Secure Forms and Parameterized Queries
@app.route('/update/<int:id>', methods=['GET', 'POST'])
def update(id):
    contact = Contact.query.get_or_404(id)
    form = ContactForm(obj=contact)
    
    if form.validate_on_submit():
        try:
            # Using parameterized queries through SQLAlchemy ORM
            contact.name = form.name.data
            contact.email = form.email.data
            contact.phone = form.phone.data
            if form.password.data:  # Only update password if provided
                contact.set_password(form.password.data)
            db.session.commit()
            flash('Contact updated successfully!', 'success')
            return redirect(url_for('index'))
        except Exception as e:
            db.session.rollback()
            flash('Error updating contact. Please try again.', 'error')
    
    return render_template('update.html', contact=contact, form=form)

# Delete with Parameterized Queries
@app.route('/delete/<int:id>')
def delete(id):
    try:
        contact = Contact.query.get_or_404(id)
        db.session.delete(contact)
        db.session.commit()
        flash('Contact deleted successfully!', 'success')
    except Exception as e:
        db.session.rollback()
        flash('Error deleting contact. Please try again.', 'error')
    return redirect(url_for('index'))

# Custom Error Handlers for Secure Error Handling
@app.errorhandler(404)
def not_found_error(error):
    return render_template('errors/404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    db.session.rollback()
    return render_template('errors/500.html'), 500

@app.errorhandler(403)
def forbidden_error(error):
    return render_template('errors/403.html'), 403

# Initialize database
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(debug=True)
