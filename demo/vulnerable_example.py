"""Deliberately insecure code, used ONLY to demonstrate the security scanners.
Never use any of these patterns in real code."""
import hashlib
import random
import subprocess
import sqlite3
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "demo-password-not-real-42"           # hard-coded secret (detect-secrets)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.check_output("ping -c 1 " + host, shell=True)   # command injection (Bandit, CodeQL)


@app.route("/user")
def user():
    name = request.args.get("name", "")
    db = sqlite3.connect("app.db")
    return str(db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())   # SQL injection


def weak_password_hash(password):
    return hashlib.md5(password.encode()).hexdigest()  # weak hashing (Bandit)


def reset_code():
    return random.randint(100000, 999999)              # weak random number for security (Bandit)