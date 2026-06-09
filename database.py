import mysql.connector
from mysql.connector import pooling
from contextlib import contextmanager
from typing import Optional
from config import DB_CONFIG, VALID_EVENT_TYPES, VALID_SENSITIVITY_LEVELS, SEVERITY_SCORES, logger

# ===============================
# DATABASE CONNECTION POOL
# ===============================
db_pool = None

def get_db_pool():
    """Lazy initialization of the database connection pool"""
    global db_pool
    if db_pool is None:
        try:
            db_pool = pooling.MySQLConnectionPool(
                pool_name="employee_security_pool",
                pool_size=5,
                pool_reset_session=True,
                **DB_CONFIG
            )
            logger.info("[✓] Database connection pool created successfully")
        except mysql.connector.Error as err:
            logger.error(f"[✗] Failed to create connection pool: {err}")
            raise
    return db_pool

@contextmanager
def get_db_connection():
    """Context manager for safe database connections"""
    conn = None
    try:
        pool = get_db_pool()
        conn = pool.get_connection()
        yield conn
    except mysql.connector.Error as err:
        logger.error(f"[✗] Database connection error: {err}")
        raise
    finally:
        if conn and conn.is_connected():
            conn.close()

# ===============================
# INPUT VALIDATION
# ===============================
def validate_employee_id(emp_id: str) -> str:
    if not emp_id or not isinstance(emp_id, str): raise ValueError("employee_id must be a non-empty string")
    if not emp_id.replace("-", "").isalnum(): raise ValueError("employee_id must be alphanumeric")
    if len(emp_id) > 20: raise ValueError("employee_id must be 20 characters or less")
    return emp_id.strip()

def validate_event_type(event_type: str) -> str:
    event_type = event_type.strip().upper()
    if event_type not in VALID_EVENT_TYPES: raise ValueError(f"Invalid event type: {event_type}")
    return event_type

def validate_sensitivity(sensitivity: str) -> str:
    sensitivity = sensitivity.strip().upper()
    if sensitivity not in VALID_SENSITIVITY_LEVELS: raise ValueError(f"Invalid sensitivity: {sensitivity}")
    return sensitivity

def validate_file_size(file_size_mb: float) -> float:
    if not isinstance(file_size_mb, (int, float)): raise ValueError("file_size_mb must be a number")
    if file_size_mb < 0: raise ValueError("file_size_mb must be non-negative")
    return float(file_size_mb)

def validate_severity_score(score: int) -> int:
    if not isinstance(score, int): raise ValueError("severity_score must be an integer")
    if score < 0 or score > 100: raise ValueError("severity_score must be between 0 and 100")
    return score

def calculate_severity(event_type: str, file_sensitivity: str = "LOW", file_size_mb: float = 0) -> int:
    """Calculate severity score based on event characteristics."""
    base_score = SEVERITY_SCORES.get(event_type, 0)
    
    sensitivity_multiplier = {"LOW": 1.0, "MEDIUM": 1.2, "HIGH": 1.5}
    base_score *= sensitivity_multiplier.get(file_sensitivity, 1.0)
    
    if file_size_mb > 500:
        base_score += 3
    elif file_size_mb > 100:
        base_score += 1
    
    return min(int(base_score), 100)

# ===============================
# DATABASE OPERATIONS
# ===============================
def create_events_table() -> bool:
    """Create the employee_events table if it doesn't exist"""
    create_table_query = """
    CREATE TABLE IF NOT EXISTS employee_events (
        id INT AUTO_INCREMENT PRIMARY KEY,
        session_id VARCHAR(50) NOT NULL,
        employee_id VARCHAR(20) NOT NULL,
        event_type VARCHAR(50) NOT NULL,
        file_size_mb FLOAT DEFAULT 0,
        file_sensitivity VARCHAR(20) DEFAULT 'LOW',
        severity_score INT DEFAULT 0,
        event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_employee_id (employee_id),
        INDEX idx_event_type (event_type),
        INDEX idx_event_time (event_time),
        CONSTRAINT chk_severity CHECK (severity_score >= 0 AND severity_score <= 100)
    )
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(create_table_query)
            conn.commit()
            cursor.close()
            logger.info("[✓] Employee events table ready")
            return True
    except mysql.connector.Error as err:
        logger.error(f"[✗] Failed to create table: {err}")
        return False

def insert_event(employee_id: str, event_type: str, session_id: str, file_size_mb: float = 0, file_sensitivity: str = "LOW", severity_score: Optional[int] = None) -> bool:
    """Insert a security event into the database with full validation."""
    try:
        employee_id = validate_employee_id(employee_id)
        event_type = validate_event_type(event_type)
        file_sensitivity = validate_sensitivity(file_sensitivity)
        file_size_mb = validate_file_size(file_size_mb)
        
        if severity_score is None:
            severity_score = calculate_severity(event_type, file_sensitivity, file_size_mb)
        else:
            severity_score = validate_severity_score(severity_score)
    except ValueError as e:
        logger.error(f"[✗] Validation error: {e}")
        return False
    
    insert_query = """
    INSERT INTO employee_events 
    (session_id, employee_id, event_type, file_size_mb, file_sensitivity, severity_score)
    VALUES (%s, %s, %s, %s, %s, %s)
    """
    values = (session_id, employee_id, event_type, file_size_mb, file_sensitivity, severity_score)
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(insert_query, values)
            conn.commit()
            cursor.close()
            logger.info(f"[✓] Event logged: {event_type} | Score: {severity_score} | Employee: {employee_id}")
            return True
    except mysql.connector.Error as err:
        logger.error(f"[✗] Database error: {err}")
        return False
    except Exception as e:
        logger.error(f"[✗] Unexpected error during insert: {e}")
        return False
