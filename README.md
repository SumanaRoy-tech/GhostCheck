# GhostCheck — Job Posting & Recruiter Risk Verification Tool

> **Expose Fake Internships, Recruiter Scams & Ghost Jobs in Seconds**

GhostCheck is a flat, editorial, zero-setup investigative tool built for students and job seekers to audit job descriptions, LinkedIn listings, and recruiter messages before applying, paying fees, or sharing KYC documents.

---

## Quick Start (Zero Build / Zero Backend)

GhostCheck runs **100% client-side** in any modern browser:

1. **Direct Open:** Double-click `index.html` to open directly in Chrome, Edge, Firefox, or Safari.
2. **Or Serve Locally (Optional):**
   ```bash
   python -m http.server 8080
   ```
   Then open `http://localhost:8080`.

---

## Key Capabilities

- **Two-Column Split Workspace**:
  - **Left Column**: Understated sample links (`Load: Fee Scam`, `Load: Ghost Job`, `Load: Legit Role`), optional Company Name and Recruiter Email/Domain inputs with monospace domain inspection, job description textarea with corner character count and `Clear` action, and `Analyze Job Posting` trigger.
  - **Right Column**: Structured inspection ruleset guide before analysis; sharp rectangular **Verdict Header** (`XX/100`, status label, 1-line reason), 3 sub-score breakdown bars, interactive annotated posting text with a plain-English explanation card directly below the text on click or hover, tailored verification checklist, and `Copy Audit Report` plain-text clipboard export.
- **Deterministic Multi-Factor Risk Engine** (`src/engine/analyzer.js`):
  - **Financial & Fee Safety** (`40%` weight + hard scam cap on upfront fee/deposit asks)
  - **Role & Requirement Realism** (`30%` weight — entry-level vs. senior experience contradictions, evergreen reposting, vague duties, hidden compensation)
  - **Recruiter & Domain Authenticity** (`30%` weight — corporate vs. free webmail domains, Telegram/WhatsApp off-platform recruiting, countdown urgency)
- **Optional Gemini API Second Opinion** (`src/engine/gemini.js`): Add a Google Gemini API key via **AI Settings** to append a secondary LLM review alongside the local ruleset (stored only in browser `localStorage`).

---

## Project Structure

```text
GhostCheck/
├── index.html                 # Flat light-editorial React 18 + Tailwind CSS workspace
├── README.md                  # Quick start and overview
└── src/
    ├── data/
    │   └── presets.js         # 3 built-in sample postings (Fee Scam, Ghost Job, Legit Role)
    ├── engine/
    │   ├── analyzer.js        # Deterministic ruleset, scoring, and plain-text report formatter
    │   └── gemini.js          # Optional Gemini REST API second-opinion client
    └── styles/
        └── custom.css         # Flat editorial surface rules and inline phrase highlight marks
```
