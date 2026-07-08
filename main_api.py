from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
import pandas as pd
from typing import List, Dict
import os

# Import existing detector logic
from ensemble_detector import get_isolation_forest_score, get_markov_score, MARKOV_AVAILABLE
from config import DATASET_PATH, logger

app = FastAPI(title="Insider Threat Detection API")

# Mount frontend static files
frontend_path = os.path.join(os.path.dirname(__file__), "frontend")
app.mount("/dashboard", StaticFiles(directory=frontend_path, html=True), name="frontend")

@app.get("/")
def redirect_to_dashboard():
    return RedirectResponse(url="/dashboard/")

# Configure CORS for the frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins, adjust in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/api/health")
def health_check():
    return {"status": "ok", "markov_available": MARKOV_AVAILABLE}

@app.get("/api/employees")
def get_employees() -> List[Dict]:
    """
    Returns a list of employees and their threat scores.
    Since MySQL and CSV have different ID formats in the mock data,
    we will combine them here for demonstration purposes.
    """
    employees = []
    try:
        df = pd.read_csv(DATASET_PATH)
        # Limit to 20 for the dashboard
        for index, row in df.head(20).iterrows():
            csv_id = row['userId']
            # Map a fake MySQL ID for demonstration
            mysql_id = f"EMP{100 + index}"
            
            ml_score = get_isolation_forest_score(csv_id)
            seq_score = get_markov_score(mysql_id)
            
            if MARKOV_AVAILABLE:
                unified_score = (ml_score * 0.5) + (seq_score * 0.5)
            else:
                unified_score = ml_score
                
            # Determine risk level
            risk_level = "LOW"
            if unified_score >= 80:
                risk_level = "CRITICAL"
            elif unified_score >= 50:
                risk_level = "MEDIUM"
                
            employees.append({
                "id": csv_id,
                "mysql_id": mysql_id,
                "ml_score": round(ml_score, 2),
                "seq_score": round(seq_score, 2),
                "unified_score": round(unified_score, 2),
                "risk_level": risk_level,
                "session_duration": row.get("sessionDuration", "0:00:00"),
                "file_accesses": int(row.get("fileAccesses", 0))
            })
    except Exception as e:
        logger.error(f"Error fetching employees: {e}")
        raise HTTPException(status_code=500, detail="Failed to load employee data")
        
    # Sort by risk (highest first)
    employees.sort(key=lambda x: x["unified_score"], reverse=True)
    return employees

@app.get("/api/threats/{employee_id}")
def get_threat_details(employee_id: str):
    """Get detailed threat analysis for a specific employee."""
    # In a real app, we'd query the DB and CSV
    # For now, we can just return the score calculation
    ml_score = get_isolation_forest_score(employee_id)
    # Using a dummy MySQL ID since we can't reliably map it backward in this mock setup without DB query
    seq_score = get_markov_score("EMP100") 
    
    if MARKOV_AVAILABLE:
        unified_score = (ml_score * 0.5) + (seq_score * 0.5)
    else:
        unified_score = ml_score
        
    return {
        "employee_id": employee_id,
        "ml_score": round(ml_score, 2),
        "seq_score": round(seq_score, 2),
        "unified_score": round(unified_score, 2),
        "markov_available": MARKOV_AVAILABLE
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main_api:app", host="0.0.0.0", port=8000, reload=True)
