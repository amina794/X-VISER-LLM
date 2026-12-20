# X-VISER

Explainable vulnerability detection and patching for C/C++ code.

## Pipeline

1. Module 1 - code representation (libclang)
2. Module 2 - detection: hybrid (rule-based findings + GraphGPS model score)
3. Module 3 - KLEE symbolic verification (Docker)
4. Module 4 - patch generation (Ollama, qwen2.5-coder:7b)
5. Module 5 - FFIPN patch validation (trust score, verdict, 5 dimensions)
6. Module 6 - report generation

Final detection is hybrid: each finding gets a hybrid score that combines rule-based confidence (weight 0.7) with the GraphGPS model probability (weight 0.3). The weights are heuristic, not learned.

## Requirements

- Windows, Python 3.12 (Python 3.14 does not work with torch), Node.js
- Modules 3 and 4 only: Docker Desktop (image klee/klee:latest) and Ollama (model qwen2.5-coder:7b)
- Detection, validation view and reports run without Docker/Ollama on already-saved results

## Setup (backend)

    cd backend
    py -3.12 -m venv venv
    .\venv\Scripts\Activate.ps1
    pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt

## Run

Backend (port 5000):

    cd backend
    powershell -ExecutionPolicy Bypass -File .\start_backend.ps1

Frontend (port 3000):

    cd frontend
    npm install
    npm start

Open http://localhost:3000, register an account, then use New Scan.
For demos use a private/InPrivate window (the browser keeps old scan data in localStorage).

## Notes

- Do not modify backend/module2/models/juliet_v1/graphgps_juliet_best.pth or backend/module2 (frozen detector).
- Backend start script sets PYTHONHASHSEED=0 so results are reproducible.

## Results and limitations

- Juliet: F1 0.703, precision 0.570, recall 0.915 on the full test split (n=9642); AUC 0.904 on a 400-function scored sample.
- Devign: AUC 0.463, close to chance. The model does not generalize to real-world code.
- FFIPN: 5-fold grouped CV on 121 labeled patches, accuracy 0.960, AUC 0.781. Labels were assigned from a rubric and are only partly spot-checked; the gain over the rule-based baseline is not statistically established.



