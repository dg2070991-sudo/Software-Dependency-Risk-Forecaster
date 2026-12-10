import sqlite3
import os
import json

DATABASE_PATH = os.environ.get("DATABASE_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "database",
    "dependency_risk.db"
)


def get_connection():
    """Create a connection to the SQLite database."""
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection


def check_connection():
    """Return True when the database file is reachable and queryable."""
    try:
        connection = get_connection()
        connection.execute("SELECT 1").fetchone()
        connection.close()
        return True
    except sqlite3.Error:
        return False


def init_db():
    """Initialize database tables."""

    os.makedirs(os.path.dirname(DATABASE_PATH), exist_ok=True)

    connection = get_connection()
    cursor = connection.cursor()

    # Store project scan information
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_name TEXT,
            filename TEXT,
            total_dependencies INTEGER DEFAULT 0,
            high_risk INTEGER DEFAULT 0,
            medium_risk INTEGER DEFAULT 0,
            low_risk INTEGER DEFAULT 0,
            overall_risk REAL DEFAULT 0,
            overall_update_score REAL,
            overall_security_score REAL,
            overall_security_level TEXT,
            score_model TEXT DEFAULT 'legacy-combined',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Store individual dependency analysis
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dependencies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            package_name TEXT NOT NULL,
            current_version TEXT,
            latest_version TEXT,
            risk_score REAL DEFAULT 0,
            risk_level TEXT,
            vulnerability_count INTEGER DEFAULT 0,
            recommendation TEXT,
            security_risk_score REAL,
            security_risk_level TEXT,
            recommended_fixed_version TEXT,
            vulnerabilities_json TEXT,
            score_model TEXT DEFAULT 'legacy-combined',
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        )
    """)

    # Migrate existing databases without changing or deleting scan history.
    migrations = {
        "scans": {
            "overall_update_score": "REAL",
            "overall_security_score": "REAL",
            "overall_security_level": "TEXT",
            "score_model": "TEXT DEFAULT 'legacy-combined'"
        },
        "dependencies": {
            "security_risk_score": "REAL",
            "security_risk_level": "TEXT",
            "recommended_fixed_version": "TEXT",
            "vulnerabilities_json": "TEXT",
            "score_model": "TEXT DEFAULT 'legacy-combined'"
        }
    }

    for table_name, columns in migrations.items():
        existing_columns = {
            row["name"]
            for row in cursor.execute(
                f"PRAGMA table_info({table_name})"
            ).fetchall()
        }
        for column_name, column_type in columns.items():
            if column_name not in existing_columns:
                cursor.execute(
                    f"ALTER TABLE {table_name} "
                    f"ADD COLUMN {column_name} {column_type}"
                )

    connection.commit()
    connection.close()

    print("Database initialized successfully!")


def save_scan(scan_data, dependencies):
    """Save scan results and dependency details."""

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scans (
            project_name,
            filename,
            total_dependencies,
            high_risk,
            medium_risk,
            low_risk,
            overall_risk,
            overall_update_score,
            overall_security_score,
            overall_security_level,
            score_model
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_data["project_name"],
        scan_data["filename"],
        scan_data["total_dependencies"],
        scan_data["high_risk"],
        scan_data["medium_risk"],
        scan_data["low_risk"],
        scan_data["overall_risk"],
        scan_data.get("overall_update_score"),
        scan_data.get("overall_security_score"),
        scan_data.get("overall_security_level"),
        scan_data.get("score_model", "split-v1")
    ))

    scan_id = cursor.lastrowid

    for dependency in dependencies:
        cursor.execute("""
            INSERT INTO dependencies (
                scan_id,
                package_name,
                current_version,
                latest_version,
                risk_score,
                risk_level,
                vulnerability_count,
                recommendation,
                security_risk_score,
                security_risk_level,
                recommended_fixed_version,
                vulnerabilities_json,
                score_model
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            dependency["package_name"],
            dependency["current_version"],
            dependency["latest_version"],
            dependency["risk_score"],
            dependency["risk_level"],
            dependency["vulnerability_count"],
            dependency["recommendation"],
            dependency.get("security_risk_score"),
            dependency.get("security_risk_level"),
            dependency.get("recommended_fixed_version"),
            json.dumps(dependency.get("vulnerabilities", [])),
            dependency.get("score_model", "split-v1")
        ))

    connection.commit()
    connection.close()

    return scan_id


def get_scan_history():
    """Retrieve previous scans."""

    connection = get_connection()

    scans = connection.execute("""
        SELECT * FROM scans
        ORDER BY created_at DESC
    """).fetchall()

    connection.close()

    return [dict(scan) for scan in scans]


def get_scan_details(scan_id):
    """Retrieve dependencies belonging to a scan."""

    connection = get_connection()

    dependencies = connection.execute("""
        SELECT * FROM dependencies
        WHERE scan_id = ?
    """, (scan_id,)).fetchall()

    connection.close()

    return [dict(dependency) for dependency in dependencies]
