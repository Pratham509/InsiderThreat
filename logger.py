import os
import sys
import threading
import time
import uuid
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

try:
    import wmi
    import win32evtlog
except ImportError:
    wmi = None
    win32evtlog = None

from config import logger, MONITOR_FOLDER
from database import create_events_table, insert_event
EMPLOYEE_ID = "EMP101" # Assume tracking this specific employee or get from session
CURRENT_SESSION_ID = str(uuid.uuid4())[:8] # Starts a new session on script launch

# ===============================
# REAL-TIME SYSTEM MONITORS
# ===============================
def monitor_usb():
    """Detects when a USB drive is inserted using WMI."""
    if wmi is None:
        logger.error("[✗] USB Monitor requires Windows WMI package (only supported on Windows)")
        return
    try:
        logger.info("[→] Starting USB Monitor...")
        c = wmi.WMI()
        watcher = c.Win32_VolumeChangeEvent.watch_for(EventType=2)
        while True:
            event = watcher()
            drive_letter = event.DriveName
            logger.info(f"[!] USB Inserted: {drive_letter}")
            insert_event(EMPLOYEE_ID, "USB_INSERT", CURRENT_SESSION_ID)
    except Exception as e:
        logger.error(f"[✗] USB Monitor Error: {e}")

class FileMonitorHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if not event.is_directory:
            try:
                size_bytes = os.path.getsize(event.src_path)
                size_mb = size_bytes / (1024 * 1024)
                
                event_type = "LARGE_FILE_ACCESS" if size_mb > 100 else "FILE_READ"
                insert_event(EMPLOYEE_ID, event_type, CURRENT_SESSION_ID, file_size_mb=size_mb)
            except Exception:
                pass # Ignore if file was quickly deleted or access denied

def monitor_files():
    """Detects file modifications in a specific directory using Watchdog."""
    try:
        logger.info(f"[→] Starting File Monitor on {MONITOR_FOLDER}...")
        if not os.path.exists(MONITOR_FOLDER):
            os.makedirs(MONITOR_FOLDER)
            
        event_handler = FileMonitorHandler()
        observer = Observer()
        observer.schedule(event_handler, MONITOR_FOLDER, recursive=True)
        observer.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            observer.stop()
        observer.join()
    except Exception as e:
        logger.error(f"[✗] File Monitor Error: {e}")

def monitor_logins():
    """Detects Windows Logins using Windows Event Log (Requires Admin)."""
    global CURRENT_SESSION_ID
    if win32evtlog is None:
        logger.error("[✗] Login Monitor requires Windows win32evtlog package (only supported on Windows)")
        return
    try:
        logger.info("[→] Starting Login Monitor...")
        server = 'localhost'
        logtype = 'Security'
        
        hand = win32evtlog.OpenEventLog(server, logtype)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        
        while True:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if events:
                for event in events:
                    if event.EventID == 4624: # Event ID 4624 is Successful Logon
                        CURRENT_SESSION_ID = str(uuid.uuid4())[:8] # Start new session
                        insert_event(EMPLOYEE_ID, "NORMAL_LOGIN", CURRENT_SESSION_ID)
                        break
            time.sleep(10) # Check every 10 seconds
    except Exception as e:
        logger.error(f"[✗] Login Monitor Error (Run as Admin!): {e}")

# ===============================
# MAIN EXECUTION
# ===============================
if __name__ == "__main__":
    logger.info("="*80)
    logger.info("Real-Time Employee Security Event Gatherer - Starting")
    logger.info("="*80)
    
    if not create_events_table():
        logger.error("[✗] Failed to initialize database. Exiting.")
        exit(1)
    
    # Start monitors in separate threads
    usb_thread = threading.Thread(target=monitor_usb, daemon=True)
    file_thread = threading.Thread(target=monitor_files, daemon=True)
    login_thread = threading.Thread(target=monitor_logins, daemon=True)
    
    usb_thread.start()
    file_thread.start()
    login_thread.start()
    
    try:
        logger.info("[✓] All monitors running. Press Ctrl+C to stop.")
        while True:
            time.sleep(1) # Keep main thread alive
    except KeyboardInterrupt:
        logger.info("[!] Stopping all monitors...")
        
    logger.info("="*80)
    logger.info("Event Gatherer - Stopped")
    logger.info("="*80)
