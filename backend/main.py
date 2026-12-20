"""
X-VISER Backend - FastAPI Main Server
"""
# --- pin libclang to the pip wheel (18.1.1) so results do not depend on the machine's LLVM ---
import os
from pathlib import Path
try:
    import clang
    for _f in (Path(clang.__file__).resolve().parent / "native").glob("libclang.*"):
        os.environ.setdefault("CLANG_LIBRARY_FILE", str(_f))
        break
except Exception:
    pass
# -----------------------------------------------------------------------------------------
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import CORS_ORIGINS
from auth.routes import router as auth_router
from module1.routes import router as module1_router
from module2.routes import router as module2_router
from module3.routes import router as module3_router
from module4.routes import router as module4_router
from module5.routes import router as module5_router
from module6.routes import router as module6_router
from module7.routes import router as module7_router

app = FastAPI(
    title="X-VISER API",
    description="Explainable Vulnerability Intelligence System with Evidence-based Reasoning",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include all routers
app.include_router(auth_router)
app.include_router(module1_router)
app.include_router(module2_router)
app.include_router(module3_router)
app.include_router(module4_router)
app.include_router(module5_router)
app.include_router(module6_router)
app.include_router(module7_router)

@app.get("/api/health")
async def health_check():
    return {
        "status": "online",
        "system": "X-VISER",
        "version": "1.0.0",
        "modules": {
            "module1": "Code Representation ✅",
            "module2": "Vulnerability Detection (GraphCodeBERT) ✅"
        }
    }

@app.get("/")
async def root():
    return {"message": "X-VISER API", "docs": "/docs"}

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  🛡️  X-VISER Backend Server")
    print("  📚 Docs: http://localhost:5000/docs")
    print("  💚 Health: http://localhost:5000/api/health")
    print("="*60 + "\n")
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=True)
