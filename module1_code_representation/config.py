"""
Configuration settings for Module 1: Code Representation & Graph Construction
"""

import os

class Config:
    # Paths
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    SAMPLE_CODE_DIR = os.path.join(BASE_DIR, "sample_code")
    OUTPUT_DIR = os.path.join(BASE_DIR, "output")
    MODELS_DIR = os.path.join(os.path.dirname(BASE_DIR), "models")
    
    # Clang settings
    # Windows: Find libclang.dll path
    CLANG_LIBRARY_PATH = r"C:\Program Files\LLVM\bin\libclang.dll"
    
    # Graph construction settings
    MAX_AST_DEPTH = 50
    MAX_PDG_NODES = 1000
    
    # Feature extraction
    EMBEDDING_DIM = 768  # For CodeBERT-style embeddings
    NODE_FEATURE_DIM = 256
    
    # Output formats
    SAVE_INTERMEDIATE_GRAPHS = True
    VISUALIZE_GRAPHS = False
    
    # Supported file types
    SUPPORTED_EXTENSIONS = ['.c', '.cpp', '.h', '.hpp']
    
    @classmethod
    def create_directories(cls):
        """Create necessary directories"""
        os.makedirs(cls.OUTPUT_DIR, exist_ok=True)
        os.makedirs(cls.SAMPLE_CODE_DIR, exist_ok=True)
        os.makedirs(cls.MODELS_DIR, exist_ok=True)