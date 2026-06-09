# Insider Threat Detection System (v2.0)

An advanced, hybrid security monitoring and anomaly detection system designed to identify suspicious employee activities. The system uses a dual-engine analysis model combining sequential behavior tracking (Markov Chains) and volumetric activity analysis (Isolation Forest) into a Unified Threat Score.

## Features
- **Real-Time Activity Monitoring**: Tracks Windows logins, USB drive insertions, and file access patterns.
- **Sequential Anomaly Engine (Markov Chain)**: Models the sequence of actions an employee performs to flag unusual workflow transitions (e.g., accessing unauthorized paths right after logging in).
- **Volumetric Anomaly Engine (Isolation Forest)**: Analyzes user activity volumes (e.g., massive file reads, extreme dwell time) using machine learning.
- **Unified Threat Scoring (Ensemble)**: Merges probabilistic sequential risk scores and volumetric ML results to flag high-risk anomalies.
- **Test Simulator**: A built-in simulator that generates synthetic normal and malicious security events to demonstrate threat detection.

---

## Repository Structure

- **`config.py`**: Centralized configuration loader for environment variables and threshold rules.
- **`database.py`**: Thread-safe MySQL connection pooling, table schemas, and data validation layers.
- **`logger.py`**: Real-time event gatherer utilizing Windows Event Logs, WMI events, and file system observers.
- **`markov_chain_analyzer.py`**: Models event sequences, calculates state transitions, and scores sequential paths.
- **`IsolationForest.py`**: Generic unsupervised machine learning pipeline for detecting outliers/anomalies in tabular user activity data.
- **`ensemble_detector.py`**: The main controller uniting sequential (database-backed) and volumetric (CSV-backed) models.
- **`simulator.py`**: Generates synthetic baseline/malicious activity and evaluates detection accuracy.

---

## Installation

### 1. Prerequisites
- **Operating System**: Windows (required for the real-time logging observers like WMI and Event Logs).
- **Python**: Version 3.8 or higher.
- **Database**: MySQL Server.

### 2. Setup Guide

1. **Clone the repository**:
   ```bash
   git clone https://github.com/your-username/InsiderThreat2.0.git
   cd InsiderThreat2.0
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables**:
   Copy the `.env.example` file to `.env`:
   ```bash
   copy .env.example .env
   ```
   Open the `.env` file and configure your local settings:
   ```env
   # Database Configuration
   DB_HOST=localhost
   DB_USER=your_mysql_username
   DB_PASSWORD=your_mysql_password
   DB_NAME=employee_security

   # Path Configurations
   DATASET_PATH=data/useractivity.csv
   MONITOR_FOLDER=C:\SensitiveData
   ```

4. **Generate the Sample ML Dataset**:
   Since real user activity logs can be large and contain sensitive information, the main dataset is not included in the repository. You can generate a synthetic test dataset by running:
   ```bash
   python generate_mock_data.py
   ```
   This will create the dataset file at `data/useractivity.csv` enabling the ML models and ensemble pipeline to run immediately.

5. **Initialize MySQL Database**:
   Make sure your MySQL server is running and the database name configured in `DB_NAME` exists. The tables will be automatically initialized when you run the scripts.

---

## Running the Application

### 1. Run the Security Monitors (Real-Time)
To monitor live events (requires Administrator privileges for Windows Security Logs):
```bash
python logger.py
```

### 2. Train and Run the Isolation Forest Model
To train the ML pipeline directly on a custom user activity CSV:
```bash
python IsolationForest.py data/useractivity.csv userId
```

### 3. Run the Presentation Demo & Simulation
To simulate normal/malicious behavior sequences and test the ensemble threat detection pipeline:
```bash
python simulator.py
```

### 4. Run the Ensemble Detector Directly
To evaluate threat scores for specific employees:
```bash
python ensemble_detector.py
```
