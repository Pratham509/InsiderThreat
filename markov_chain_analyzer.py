"""
Markov Chain Anomaly Detector for Employee Security Events
Analyzes event sequences and generates anomaly scores based on state transitions
"""

import json
import numpy as np
from collections import defaultdict, Counter
from typing import Dict, List, Optional

# Import centralized config and database functions
from config import logger, VALID_EVENT_TYPES
from database import get_db_connection

# ===============================
# MARKOV CHAIN CLASS
# ===============================

class MarkovChainAnalyzer:
    """
    Analyzes employee security events using Markov Chain analysis.
    Builds state transition matrix and detects anomalies based on unusual transitions.
    """
    
    def __init__(self, smoothing_factor: float = 0.01):
        """
        Initialize the Markov Chain Analyzer
        
        Args:
            smoothing_factor: Laplace smoothing to handle unseen transitions (0-1)
        """
        self.transition_matrix = defaultdict(lambda: defaultdict(int))
        self.state_counts = Counter()
        self.smoothing_factor = smoothing_factor
        self.all_states = set()
        self.total_transitions = 0
        self.baseline_probability = 0.0
        logger.info(f"[→] Markov Chain Analyzer initialized (smoothing={smoothing_factor})")
    
    def add_sequence(self, event_sequence: List[str]) -> None:
        """
        Add an event sequence to build the transition matrix
        
        Args:
            event_sequence: List of event types in chronological order
        """
        if len(event_sequence) < 2:
            return
        
        for i in range(len(event_sequence) - 1):
            current_state = event_sequence[i]
            next_state = event_sequence[i + 1]
            
            self.transition_matrix[current_state][next_state] += 1
            self.state_counts[current_state] += 1
            self.all_states.add(current_state)
            self.all_states.add(next_state)
            self.total_transitions += 1
    
    def get_transition_probability(self, from_state: str, to_state: str) -> float:
        """
        Get the probability of transitioning from one state to another
        with Laplace smoothing
        
        Args:
            from_state: Current event type
            to_state: Next event type
            
        Returns:
            float: Transition probability (0-1)
        """
        self.all_states.add(from_state)
        self.all_states.add(to_state)
        
        num_states = len(self.all_states)
        count = self.transition_matrix[from_state][to_state]
        total = self.state_counts[from_state]
        
        if total == 0:
            return 1.0 / num_states
        
        # Laplace smoothing: (count + smoothing) / (total + smoothing * num_states)
        smoothed_probability = (count + self.smoothing_factor) / (total + self.smoothing_factor * num_states)
        return smoothed_probability
    
    def analyze_sequence(self, event_sequence: List[str], 
                        severity_scores: List[int] = None) -> Dict:
        """
        Analyze a sequence of events and compute anomaly score
        
        Args:
            event_sequence: List of event types
            severity_scores: Optional list of severity scores for each event
            
        Returns:
            Dict containing:
                - anomaly_score: 0-100 (higher = more anomalous)
                - transition_scores: List of scores for each transition
                - unusual_transitions: List of unusual transitions
                - explanation: Human-readable explanation
        """
        if len(event_sequence) < 2:
            return {
                "anomaly_score": 0,
                "transition_scores": [],
                "unusual_transitions": [],
                "explanation": "Sequence too short to analyze"
            }
        
        transition_scores = []
        unusual_transitions = []
        raw_anomaly_score = 0
        
        for i in range(len(event_sequence) - 1):
            current = event_sequence[i]
            next_event = event_sequence[i + 1]
            
            # Get transition probability
            prob = self.get_transition_probability(current, next_event)
            
            # Convert to anomaly score (1 - prob)
            # More unusual transitions = higher anomaly score
            transition_anomaly = 1.0 - prob
            transition_scores.append(transition_anomaly)
            
            # Track unusual transitions (prob < 0.2)
            if prob < 0.2:
                unusual_transitions.append({
                    "from": current,
                    "to": next_event,
                    "probability": round(prob, 4),
                    "position": i
                })
            
            # Weighted by severity if available
            if severity_scores and i < len(severity_scores):
                weight = 1.0 + (severity_scores[i] / 100.0)  # Weight by severity
                raw_anomaly_score += transition_anomaly * weight
            else:
                raw_anomaly_score += transition_anomaly
        
        # Normalize anomaly score to 0-100
        if transition_scores:
            avg_anomaly = raw_anomaly_score / len(transition_scores)
        else:
            avg_anomaly = 0
        
        # Apply sigmoid-like scaling for better distribution
        anomaly_score = min(100, int(avg_anomaly * 100))
        
        # Build explanation
        explanation = self._build_explanation(event_sequence, unusual_transitions, anomaly_score)
        
        return {
            "anomaly_score": anomaly_score,
            "transition_scores": transition_scores,
            "unusual_transitions": unusual_transitions,
            "explanation": explanation,
            "avg_transition_probability": round(np.mean([self.get_transition_probability(
                event_sequence[i], event_sequence[i+1]) for i in range(len(event_sequence)-1)]), 4)
        }
    
    def _build_explanation(self, sequence: List[str], unusual: List, score: int) -> str:
        """Build human-readable explanation of anomaly"""
        if score >= 75:
            severity = "CRITICAL"
        elif score >= 50:
            severity = "HIGH"
        elif score >= 25:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        
        explanation = f"[{severity}] Anomaly Score: {score}/100. "
        
        if unusual:
            explanation += f"Detected {len(unusual)} unusual transition(s): "
            transitions_str = ", ".join([f"{u['from']}→{u['to']}" for u in unusual[:3]])
            explanation += transitions_str
            if len(unusual) > 3:
                explanation += f" (+{len(unusual)-3} more)"
        else:
            explanation += "Sequence appears normal based on historical patterns."
        
        return explanation
    
    def get_transition_matrix_dict(self) -> Dict:
        """Get transition matrix as dictionary for export"""
        return {
            from_state: dict(to_states) 
            for from_state, to_states in self.transition_matrix.items()
        }
    
    def get_stats(self) -> Dict:
        """Get analyzer statistics"""
        return {
            "total_transitions": self.total_transitions,
            "unique_states": len(self.all_states),
            "states": sorted(list(self.all_states)),
            "total_sequences_analyzed": sum(self.state_counts.values()),
            "transition_matrix": self.get_transition_matrix_dict()
        }

# ===============================
# DATA RETRIEVAL
# ===============================

def fetch_events_by_employee(employee_id: str, limit: int = None) -> List[Dict]:
    """
    Fetch all events for an employee from database
    """
    query = """
    SELECT id, session_id, event_type, severity_score, file_sensitivity, 
           file_size_mb, event_time
    FROM employee_events
    WHERE employee_id = %s
    ORDER BY event_time ASC
    """
    
    if limit:
        query += f" LIMIT {limit}"
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, (employee_id,))
            events = cursor.fetchall()
            cursor.close()
            logger.info(f"[✓] Fetched {len(events)} events for {employee_id}")
            return events
    except Exception as err:
        logger.error(f"[✗] Failed to fetch events: {err}")
        return []

def fetch_all_employees() -> List[str]:
    """Fetch all unique employee IDs from database"""
    query = "SELECT DISTINCT employee_id FROM employee_events ORDER BY employee_id"
    
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query)
            employees = [row[0] for row in cursor.fetchall()]
            cursor.close()
            logger.info(f"[✓] Found {len(employees)} unique employees")
            return employees
    except Exception as err:
        logger.error(f"[✗] Failed to fetch employees: {err}")
        return []

# ===============================
# ANOMALY DETECTION
# ===============================

def detect_anomalies_for_employee(employee_id: str, analyzer: MarkovChainAnalyzer = None,
                                   min_anomaly_score: int = 30) -> Dict:
    """
    Detect anomalies in an employee's event history.
    If no trained analyzer is provided, it trains one on the fly.
    """
    if not analyzer:
        analyzer = train_markov_chain()
        
    events = fetch_events_by_employee(employee_id)
    
    if not events:
        logger.warning(f"[-] No events found for {employee_id}")
        return {"anomaly_score": 0.0}
    
    sessions = defaultdict(list)
    
    # Group events by session
    for event in events:
        session_id = event['session_id']
        sessions[session_id].append(event)
    
    # We will return the highest anomaly score found in any session
    highest_score = 0.0
    
    for session_id, session_events in sorted(sessions.items()):
        event_sequence = [e['event_type'] for e in session_events]
        severity_scores = [e['severity_score'] for e in session_events]
        
        result = analyzer.analyze_sequence(event_sequence, severity_scores)
        if result['anomaly_score'] > highest_score:
            highest_score = result['anomaly_score']
            
    return {"anomaly_score": highest_score}

# ===============================
# ANALYSIS PIPELINE
# ===============================

def train_markov_chain(employees: List[str] = None) -> MarkovChainAnalyzer:
    """
    Train Markov Chain on historical employee data
    """
    analyzer = MarkovChainAnalyzer(smoothing_factor=0.01)
    
    if not employees:
        employees = fetch_all_employees()
    
    logger.info(f"[→] Training Markov Chain on {len(employees)} employees...")
    
    for emp_id in employees:
        events = fetch_events_by_employee(emp_id)
        
        if events:
            # Group by session
            sessions = defaultdict(list)
            for event in events:
                sessions[event['session_id']].append(event['event_type'])
            
            # Add each session as a sequence
            for session_events in sessions.values():
                analyzer.add_sequence(session_events)
    
    return analyzer


def compute_transition_matrices(
    analyzer: MarkovChainAnalyzer,
    states: Optional[List[str]] = None,
) -> Dict:
    """
    Build count and smoothed transition matrices aligned with config event types.

    Uses DB-backed training via train_markov_chain(); states default to VALID_EVENT_TYPES
    from config.py so rows/columns match your application vocabulary.
    """
    ordered = sorted(states if states is not None else VALID_EVENT_TYPES)
    counts = {
        src: {dst: int(analyzer.transition_matrix[src][dst]) for dst in ordered}
        for src in ordered
    }
    probabilities = {
        src: {
            dst: round(analyzer.get_transition_probability(src, dst), 6)
            for dst in ordered
        }
        for src in ordered
    }
    return {
        "states": ordered,
        "transition_counts": counts,
        "transition_probabilities_smoothed": probabilities,
        "analyzer_stats": {
            "total_transitions": analyzer.total_transitions,
            "unique_states": len(analyzer.all_states),
        },
    }


if __name__ == "__main__":
    # Uses DB credentials from config.py / .env; trains on all employees in employee_events.
    trained = train_markov_chain()
    report = compute_transition_matrices(trained)
    print(json.dumps(report, indent=2))
