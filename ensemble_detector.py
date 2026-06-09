import sys
import pandas as pd
from config import logger, DATASET_PATH

# Import Isolation Forest pipeline
try:
    from IsolationForest import train_isolation_forest
except ImportError as e:
    logger.error(f"[✗] Could not import IsolationForest.py: {e}")
    sys.exit(1)

# Import Markov Chain Analyzer (Graceful degradation if missing)
try:
    from markov_chain_analyzer import detect_anomalies_for_employee
    MARKOV_AVAILABLE = True
except ImportError:
    logger.warning("[!] markov_chain_analyzer.py not found in the main directory!")
    logger.warning("[!] Please extract it from markov1.zip to fully enable the Ensemble.")
    MARKOV_AVAILABLE = False

def preprocess_data(df):
    """Converts specific columns into usable numeric formats for ML."""
    logger.info("[→] Preprocessing user activity dataset...")
    
    # Convert sessionDuration (H:MM:SS) to total seconds
    def time_to_seconds(t):
        try:
            h, m, s = map(int, str(t).split(':'))
            return h * 3600 + m * 60 + s
        except:
            return 0
            
    if 'sessionDuration' in df.columns:
        df['sessionDuration_seconds'] = df['sessionDuration'].apply(time_to_seconds)
        df = df.drop(columns=['sessionDuration'])
        
    # Drop the anomalousActivity column as requested
    if 'anomalousActivity' in df.columns:
        df = df.drop(columns=['anomalousActivity'])
        
    return df

def get_isolation_forest_score(csv_user_id: str) -> float:
    """Trains the ML model and fetches the volume anomaly score for a specific user."""
    logger.info("[→] Booting up Isolation Forest ML Model...")
    try:
        df = pd.read_csv(DATASET_PATH)
        df = preprocess_data(df)
        df = train_isolation_forest(df, features_to_drop=['userId'])
        
        # Look up the user
        user_data = df[df['userId'] == csv_user_id]
        if user_data.empty:
            logger.warning(f"[-] User '{csv_user_id}' not found in the Kaggle CSV dataset.")
            return 0.0
            
        score = user_data.iloc[0]['isolation_forest_score']
        logger.info(f"[✓] Isolation Forest Score generated: {score}/100")
        return float(score)
    except Exception as e:
        logger.error(f"[✗] Failed to generate ML score: {e}")
        return 0.0

def get_markov_score(mysql_emp_id: str) -> float:
    """Fetches the sequential anomaly score from the live MySQL database."""
    if not MARKOV_AVAILABLE:
        return 0.0
        
    logger.info("[→] Querying Markov Chain Analyzer...")
    try:
        result = detect_anomalies_for_employee(mysql_emp_id)
        if not result:
            logger.warning(f"[-] No sequence data found in MySQL for '{mysql_emp_id}'.")
            return 0.0
            
        score = result.get('anomaly_score', 0.0)
        logger.info(f"[✓] Markov Chain Score generated: {score}/100")
        return float(score)
    except Exception as e:
        logger.error(f"[✗] Failed to generate Markov score: {e}")
        return 0.0

def run_ensemble(mysql_emp_id: str, csv_user_id: str):
    """The master orchestrator that combines both models."""
    print("\n" + "="*80)
    print(f"INSIDER THREAT ENSEMBLE DETECTOR".center(80))
    print("="*80)
    
    print(f"\n[TARGET] Investigating Employee...")
    print(f"  • Live System ID: {mysql_emp_id}")
    print(f"  • Volume Log ID:  {csv_user_id}\n")
    
    # Get scores
    ml_score = get_isolation_forest_score(csv_user_id)
    seq_score = get_markov_score(mysql_emp_id)
    
    # Calculate Unified Threat Score (50/50 Weighting)
    if MARKOV_AVAILABLE:
        unified_score = (ml_score * 0.5) + (seq_score * 0.5)
        print("\n" + "-"*80)
        print(f"1. Volumetric Anomaly (ML):    {ml_score:.2f} / 100")
        print(f"2. Sequential Anomaly (Markov): {seq_score:.2f} / 100")
        print("-"*80)
    else:
        unified_score = ml_score
        print("\n" + "-"*80)
        print(f"1. Volumetric Anomaly (ML):    {ml_score:.2f} / 100")
        print(f"2. Sequential Anomaly (Markov): OFFLINE (Missing File)")
        print("-"*80)
        
    print(f"FINAL UNIFIED THREAT SCORE:   {unified_score:.2f} / 100")
    print("-"*80)
    
    # Recommendation Engine
    if unified_score >= 80:
        print("\n[CRITICAL THREAT] Immediate action required! Lock account and initiate audit.")
    elif unified_score >= 50:
        print("\n[SUSPICIOUS ACTIVITY] Medium risk. Send alert to IT Security for manual review.")
    else:
        print("\n[SAFE] Behavior falls within normal expected patterns.")
        
    print("="*80 + "\n")

if __name__ == "__main__":
    # Test values
    # MySQL ID from your simulation
    TEST_MYSQL_ID = "EMP101" 
    
    # Dynamically select a real user ID from the dataset if available
    TEST_CSV_ID = "3ca2dfa1-2b31-4e39-b0bf-"
    try:
        df = pd.read_csv(DATASET_PATH)
        if 'userId' in df.columns and not df['userId'].empty:
            TEST_CSV_ID = df['userId'].iloc[0]
            logger.info(f"[✓] Dynamically selected test user '{TEST_CSV_ID}' from the CSV dataset")
    except Exception:
        logger.warning(f"[!] Could not read CSV to select a user dynamically. Using default: {TEST_CSV_ID}")
        
    run_ensemble(TEST_MYSQL_ID, TEST_CSV_ID)
