
import sqlite3
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "neuralshield.db")


def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT NOT NULL,
            module TEXT NOT NULL,
            risk TEXT NOT NULL,
            score INTEGER NOT NULL,
            reasons TEXT,
            threat_types TEXT,
            indicators TEXT,
            recommendations TEXT,
            created_at TEXT NOT NULL
        )
    """)

    # Safely add user_id to an existing analyses table.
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
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(analysis_id) REFERENCES analyses(id)
        )
    """)

    connection.commit()
    connection.close()


def create_user(username, email, password_hash):
    connection = get_connection()

    try:
        connection.execute("""
            INSERT INTO users
            (username, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            email,
            password_hash,
            datetime.now().isoformat(timespec="seconds")
        ))

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def get_user_by_email(email):
    connection = get_connection()

    user = connection.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    connection.close()
    return user


if __name__ == "__main__":
    initialize_database()
    print("NeuralShield AI database initialized successfully.")
