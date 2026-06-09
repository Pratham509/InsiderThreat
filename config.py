import os
import logging
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# ===============================
# LOGGING CONFIGURATION
# ===============================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('employee_security.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("insider_theft_logger")

# ===============================
# DATABASE CREDENTIALS
# ===============================
DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "employee_security")
}

# ===============================
# PATH CONFIGURATIONS
# ===============================
DATASET_PATH = os.getenv("DATASET_PATH", "data/useractivity.csv")
MONITOR_FOLDER = os.getenv("MONITOR_FOLDER", r"C:\SensitiveData")

# ===============================
# SYSTEM CONSTANTS & RULES
# ===============================
VALID_EVENT_TYPES = {
    "NORMAL_LOGIN",
    "FILE_READ",
    "USB_INSERT",
    "LARGE_FILE_ACCESS",
    "UNAUTHORIZED_PATH_ACCESS"
}

VALID_SENSITIVITY_LEVELS = {"LOW", "MEDIUM", "HIGH"}

SEVERITY_SCORES = {
    "NORMAL_LOGIN": 1,
    "FILE_READ": 2,
    "USB_INSERT": 5,
    "LARGE_FILE_ACCESS": 8,
    "UNAUTHORIZED_PATH_ACCESS": 10
}
