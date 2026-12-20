"""
Module 1 Service Layer
"""
import sys
import os
from pathlib import Path
from typing import Dict, Any

# FIXED: Add project root to path
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
sys.path.insert(0, str(PROJECT_ROOT))

from module1_code_representation.src.ast_generator_OLD import ASTGenerator
from module1_code_representation.src.pdg_builder_OLD import PDGBuilder
from module1_code_representation.src.feature_extractor import FeatureExtractor
from module1_code_representation.src.graph_optimizer import GraphOptimizer
from module1_code_representation.src.context_preserver import ContextPreserver
from config import SCAN_MODES

class Module1Service:
    """Service for Module 1 operations"""
    
    def __init__(self):
        self.ast_generator = ASTGenerator(verbose=False)
        self.pdg_builder = PDGBuilder(verbose=False)
        self.feature_extractor = FeatureExtractor(embedding_dim=256)
        self.graph_optimizer = GraphOptimizer()
        self.context_preserver = ContextPreserver()
    
    def analyze_file(self, file_path: str, scan_mode: str) -> Dict[str, Any]:
        """
        Analyze C/C++ file through Module 1 pipeline
        """
        mode_config = SCAN_MODES.get(scan_mode, SCAN_MODES["fast"])
        result = {
            "stages": {},
            "summary": {
                "scan_mode": scan_mode,
                "file_name": os.path.basename(file_path)
            }
        }
        
        # Stage 1: AST Generation (always run)
        try:
            ast_result = self.ast_generator.generate_ast(file_path, save_json=False)
            
            result["stages"]["ast"] = {
                "status": "success",
                "total_nodes": ast_result["statistics"]["total_nodes"],
                "functions_found": ast_result["statistics"]["function_count"],
                "functions_list": [
                    f.get("name", "") 
                    for f in ast_result.get("functions", [])[:10]
                ],
                "diagnostics": ast_result.get("translation_unit_diagnostics", 0)
            }
            result["summary"]["ast_nodes"] = ast_result["statistics"]["total_nodes"]
            result["summary"]["functions"] = ast_result["statistics"]["function_count"]
            
        except Exception as e:
            result["stages"]["ast"] = {"status": "error", "error": str(e)}
            return result
        
        # Stage 2: PDG Construction (standard + deep)
        if mode_config.get("pdg", False):
            try:
                translation_unit = self.ast_generator.parse_file(file_path)
                pdg = self.pdg_builder.build_pdg(translation_unit, ast_result)
                
                import networkx as nx
                
                result["stages"]["pdg"] = {
                    "status": "success",
                    "nodes": pdg.number_of_nodes(),
                    "edges": pdg.number_of_edges(),
                    "density": round(nx.density(pdg), 4)
                }
                result["summary"]["pdg_nodes"] = pdg.number_of_nodes()
                result["summary"]["pdg_edges"] = pdg.number_of_edges()
                
            except Exception as e:
                result["stages"]["pdg"] = {"status": "error", "error": str(e)}
        
        # Stage 3: Feature Extraction (deep mode)
        if mode_config.get("features", False):
            try:
                if 'pdg' not in locals():
                    translation_unit = self.ast_generator.parse_file(file_path)
                    pdg = self.pdg_builder.build_pdg(translation_unit, ast_result)
                
                features = self.feature_extractor.extract_all_features(pdg)
                
                result["stages"]["features"] = {
                    "status": "success",
                    "nodes_with_features": len(features["node_features"]),
                    "edges_with_features": len(features["edge_features"]),
                    "embedding_dim": self.feature_extractor.embedding_dim
                }
                
            except Exception as e:
                result["stages"]["features"] = {"status": "error", "error": str(e)}
        
        return result

# Singleton
module1_service = Module1Service()