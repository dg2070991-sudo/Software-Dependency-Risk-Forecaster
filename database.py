import sqlite3
import os

DATABASE_PATH = os.path.join(
    os.path.dirname(__file__),
    "database",
    "dependency_risk.db"
)


def get_connection():
    """Create a connection to the SQLite database."""
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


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
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        )
    """)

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
            overall_risk
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_data["project_name"],
        scan_data["filename"],
        scan_data["total_dependencies"],
        scan_data["high_risk"],
        scan_data["medium_risk"],
        scan_data["low_risk"],
        scan_data["overall_risk"]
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
                recommendation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            dependency["package_name"],
            dependency["current_version"],
            dependency["latest_version"],
            dependency["risk_score"],
            dependency["risk_level"],
            dependency["vulnerability_count"],
            dependency["recommendation"]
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