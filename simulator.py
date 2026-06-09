import random
import uuid
from config import logger
from database import create_events_table, insert_event, get_db_connection

# Define simulation parameters specific to the simulator
FILE_SIZE_RANGE = (100, 500)
SESSION_EVENTS = 5

# ===============================
# SIMULATION LOGIC
# ===============================
def simulate_behavior(employee_id: str, session_count: int = 1, behavior_type: str = "normal") -> int:
    """Simulate employee security events for testing/demo purposes"""
    events_logged = 0
    
    for session_num in range(session_count):
        session_id = str(uuid.uuid4())[:8]
        logger.info(f"[→] Starting {behavior_type} session {session_num + 1}/{session_count} - ID: {session_id}")
        
        # Every session starts with a login
        success = insert_event(employee_id, "NORMAL_LOGIN", session_id)
        if success: events_logged += 1
        
        for _ in range(SESSION_EVENTS - 1):
            event_choice = random.random()
            
            if behavior_type == "normal":
                # Normal pattern: lots of reading, low risk
                if event_choice < 0.85:
                    success = insert_event(employee_id, "FILE_READ", session_id)
                else:
                    success = insert_event(employee_id, "USB_INSERT", session_id, file_sensitivity="LOW")
            
            elif behavior_type == "malicious":
                # Malicious pattern: anomalous sequences, large files, unauthorized paths
                if event_choice < 0.4:
                    success = insert_event(employee_id, "UNAUTHORIZED_PATH_ACCESS", session_id)
                elif event_choice < 0.8:
                    file_size = random.uniform(*FILE_SIZE_RANGE) + 500  # Extra large
                    success = insert_event(employee_id, "LARGE_FILE_ACCESS", session_id, file_size_mb=file_size, file_sensitivity="HIGH")
                else:
                    success = insert_event(employee_id, "USB_INSERT", session_id, file_sensitivity="HIGH")
                    
            else:
                # Random pattern (fallback)
                if event_choice < 0.3:
                    success = insert_event(employee_id, "NORMAL_LOGIN", session_id)
                elif event_choice < 0.5:
                    success = insert_event(employee_id, "FILE_READ", session_id)
                elif event_choice < 0.7:
                    success = insert_event(employee_id, "USB_INSERT", session_id)
                elif event_choice < 0.9:
                    file_size = random.uniform(*FILE_SIZE_RANGE)
                    success = insert_event(employee_id, "LARGE_FILE_ACCESS", session_id, file_size_mb=file_size, file_sensitivity="HIGH")
                else:
                    success = insert_event(employee_id, "UNAUTHORIZED_PATH_ACCESS", session_id)
            
            if success:
                events_logged += 1
                
    return events_logged

def display_recent_events(limit: int = 10) -> None:
    """Display the most recent events from the database"""
    query = """
    SELECT id, session_id, employee_id, event_type, 
           file_size_mb, file_sensitivity, severity_score, event_time
    FROM employee_events
    ORDER BY event_time DESC
    LIMIT %s
    """
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, (limit,))
            rows = cursor.fetchall()
            cursor.close()
            
            if not rows:
                logger.info("[-] No events found in database")
                return
            
            logger.info(f"\n{'='*80}\nRecent {len(rows)} Events:\n{'='*80}")
            for row in rows:
                print(f"[{row['event_time']}] {row['employee_id']:12} | "
                      f"{row['event_type']:25} | Severity: {row['severity_score']:3} | "
                      f"Session: {row['session_id']}")
            print(f"{'='*80}\n")
    except Exception as e:
        logger.error(f"[✗] Failed to retrieve events: {e}")

def draw_transition_matrix(analyzer) -> None:
    """Draws a visual representation of the Markov Chain transition matrix."""
    print("\n" + "="*80)
    print("MARKOV CHAIN TRANSITION MATRIX (Learned Baseline)".center(80))
    print("="*80)
    
    states = sorted(list(analyzer.all_states))
    if not states:
        print("[-] No state transitions learned yet.")
        print("="*80 + "\n")
        return
        
    # Print Header
    header = f"{'State':<28}" + "".join([f"{s[:6]:>9}" for s in states])
    print(header)
    print("-" * len(header))
    
    # Print Matrix Rows
    for from_state in states:
        row = f"{from_state:<28}"
        for to_state in states:
            prob = analyzer.get_transition_probability(from_state, to_state)
            row += f"{prob:>9.2f}"
        print(row)
    print("="*80 + "\n")


# ===============================
# MAIN EXECUTION (PRESENTATION MODE)
# ===============================
if __name__ == "__main__":
    import time
    
    print("\n" + "#"*80)
    print("INSIDER THREAT DETECTION SYSTEM - PRESENTATION DEMO".center(80))
    print("#"*80 + "\n")
    
    logger.info("Initializing database...")
    if not create_events_table():
        logger.error("[✗] Failed to initialize database. Exiting.")
        exit(1)
    
    # ==========================================
    # PHASE 1: DATA SIMULATION (MySQL)
    # ==========================================
    print("\n" + "="*80)
    print("PHASE 1: SYNTHETIC DATA GENERATION".center(80))
    print("="*80)
    time.sleep(1)
    
    normal_employees = ["EMP101", "EMP102", "EMP103"]
    num_normal_sessions = 3
    
    logger.info(f"[→] Simulating normal baseline for employees: {normal_employees}...")
    total_normal_events = 0
    for emp_id in normal_employees:
        total_normal_events += simulate_behavior(emp_id, session_count=num_normal_sessions, behavior_type="normal")
    logger.info(f"[✓] Logged {total_normal_events} normal baseline events")

    threat_employee = "EMP101"
    num_threat_sessions = 1
    
    logger.info(f"\n[→] Simulating insider threat behavior for {threat_employee}...")
    threat_events = simulate_behavior(threat_employee, session_count=num_threat_sessions, behavior_type="malicious")
    logger.info(f"[✓] Logged {threat_events} malicious events")
    
    # ==========================================
    # PHASE 2: MARKOV CHAIN (SEQUENTIAL MODEL)
    # ==========================================
    print("\n" + "="*80)
    print("PHASE 2: MARKOV CHAIN ANALYSIS".center(80))
    print("="*80)
    time.sleep(1)
    
    try:
        from markov_chain_analyzer import train_markov_chain
        logger.info("[→] Training Markov Chain on historical data...")
        analyzer = train_markov_chain()
        draw_transition_matrix(analyzer)
    except ImportError as e:
        logger.error(f"[✗] Could not load Markov Chain: {e}")
        
    # ==========================================
    # PHASE 3: ISOLATION FOREST & ENSEMBLE
    # ==========================================
    print("\n" + "="*80)
    print("PHASE 3: ISOLATION FOREST & ENSEMBLE EVALUATION".center(80))
    print("="*80)
    time.sleep(1)
    
    try:
        from ensemble_detector import run_ensemble
        
        # Test targets: EMP101 from MySQL (Sequential), and a CSV UUID (Volumetric)
        mysql_target_id = "EMP101"
        csv_target_id = "3ca2dfa1-2b31-4e39-b0bf-"
        
        # This will trigger IsolationForest output, Markov Chain anomaly score, and final unification
        run_ensemble(mysql_target_id, csv_target_id)
        
    except ImportError as e:
        logger.error(f"[✗] Could not load Ensemble Detector: {e}")
        
    print("\n" + "#"*80)
    print("DEMONSTRATION COMPLETE".center(80))
    print("#"*80 + "\n")
