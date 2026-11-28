# 🛡️ PhishGuard AI
### Agentic AI-Powered Phishing Investigation & Threat Intelligence Assistant

PhishGuard AI is an AI-powered security investigation system designed to analyze suspicious emails, identify potentially malicious URL indicators, retrieve available threat intelligence, and generate structured investigation reports.

The system combines deterministic security analysis tools with an AI-powered investigation workflow orchestrated using LangGraph.

## 🚀 Key Features

- **Email Analysis:** Extracts sender information, subject, suspicious phrases, and URLs from email content.
- **URL Risk Analysis:** Inspects URL structure and identifies suspicious characteristics without visiting the URL.
- **Threat Intelligence:** Retrieves existing URL reputation reports through the VirusTotal API.
- **Agentic Workflow:** Uses LangGraph to coordinate multiple investigation stages.
- **AI Investigation Reports:** Uses Google Gemini to generate readable, evidence-grounded security reports.
- **Risk Assessment:** Calculates a heuristic risk score using collected investigation evidence.
- **Investigation History:** Stores investigation summaries in a local SQLite database.
- **Threat Analytics:** Displays investigation statistics and risk distribution.
- **PDF Export:** Generates downloadable investigation reports.

## 🏗️ System Architecture

```text
             Suspicious Email
                    |
                    v
             Email Analysis
                    |
                    v
              URL Analysis
                    |
                    v
          Threat Intelligence
                    |
                    v
             Risk Assessment
                    |
                    v
          Gemini AI Report
                    |
                    v
          Investigation Output
                    |
          ---------------------
          |         |         |
        SQLite   Analytics   PDF
          |
       Streamlit Dashboard
```

## 🧰 Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Frontend | Streamlit |
| AI Model | Google Gemini |
| Agent Orchestration | LangGraph |
| LLM Integration | LangChain |
| Threat Intelligence | VirusTotal API |
| Database | SQLite |
| PDF Generation | ReportLab |
| Data Processing | Pandas |

## 📁 Project Structure

```text
PhishGuard-AI/
│
├── modules/
│   ├── email_analyzer.py
│   ├── url_analyzer.py
│   ├── threat_intel.py
│   ├── risk_engine.py
│   ├── ai_agent.py
│   ├── history_manager.py
│   ├── analytics.py
│   └── pdf_report.py
│
├── data/
│   └── phishguard_history.db
│
├── reports/
│
├── app.py
├── requirements.txt
├── .env
├── .gitignore
└── README.md
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PhishGuard-AI
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Configure API keys

Create a `.env` file in the project root:

```env
GOOGLE_API_KEY=your_google_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```

Keep your API keys private. Never commit your `.env` file.

### 5. Run the application

```bash
python -m streamlit run app.py
```

The application will open in your browser.

## 🔍 Investigation Workflow

1. Submit an email for analysis.
2. Extract sender details, suspicious phrases, and embedded URLs.
3. Analyze URL characteristics.
4. Optionally retrieve existing VirusTotal reputation reports.
5. Calculate a heuristic risk score using available evidence.
6. Generate an AI-assisted investigation report.
7. Save the investigation summary in SQLite.
8. Review analytics and export reports.

## ⚖️ Risk Assessment

PhishGuard AI uses a rule-based heuristic scoring mechanism to assess the evidence collected during an investigation.

The risk score is a prioritization indicator, not a calibrated probability that an email is malicious.

A low score does not guarantee that an email is safe.

## 🔐 Security and Limitations

- URLs are analyzed structurally; the application does not automatically visit them.
- VirusTotal lookups retrieve existing reports rather than submitting URLs for scanning.
- Threat intelligence results may be unavailable or rate-limited.
- Email content is treated as untrusted input.
- The application does not execute attachments or automatically block senders.
- AI-generated findings should be independently verified.
- Do not submit confidential internal URLs to third-party threat intelligence services.

## 🎯 Project Objective

The objective of PhishGuard AI is to demonstrate how deterministic security analysis, threat intelligence, AI-assisted reasoning, and workflow orchestration can be combined into a practical phishing investigation assistant.

## 👩‍💻 Author

Developed as an AI and cybersecurity portfolio project.

---

**PhishGuard AI — Investigate smarter. Detect suspicious signals. Make evidence-based decisions.**


## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Streamlit Dashboard] --> B[LangGraph Investigation Workflow]

    B --> C[Email Analyzer]
    B --> D[URL Analyzer]
    B --> E[VirusTotal Threat Intelligence]
    
    C --> F[Risk Assessment Engine]
    D --> F
    E --> F

    F --> G[Gemini AI Report Generation]

    G --> H[SQLite Investigation History]
    G --> I[PDF Report Generation]

    H --> J[Analytics Dashboard]
```
