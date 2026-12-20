"""
Module 2 Service Layer
Connects Module 1 output to vulnerability detection
"""
import sys
import os
import json
from pathlib import Path

# Add project paths
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
sys.path.insert(0, str(PROJECT_ROOT))

from module1_code_representation.src.ast_generator_OLD import ASTGenerator
from module1_code_representation.src.pdg_builder_OLD import PDGBuilder
from module1_code_representation.src.feature_extractor import FeatureExtractor
from module1_code_representation.src.graph_optimizer import GraphOptimizer

from .models import VulnerabilityDetector
from .trainer import train_if_needed

class Module2Service:
    """Service for vulnerability detection"""
    
    def __init__(self):
        # Module 1 components
        self.ast_generator = ASTGenerator(verbose=False)
        self.pdg_builder = PDGBuilder(verbose=False)
        self.feature_extractor = FeatureExtractor(embedding_dim=256)
        self.graph_optimizer = GraphOptimizer()
        
        # Module 2 detector
        model_path = BACKEND_DIR / 'data' / 'models' / 'graph_transformer.pth'
        
        # Train if no model exists
        train_if_needed(str(model_path))
        
        self.detector = VulnerabilityDetector(
            model_path=str(model_path) if model_path.exists() else None
        )
    
    def detect_vulnerabilities(self, file_path: str, scan_mode: str = 'fast'):
        """
        Complete pipeline: Module 1 + Module 2
        
        Args:
            file_path: Path to C/C++ file
            scan_mode: 'fast', 'standard', 'deep'
            
        Returns:
            Dictionary with vulnerabilities and metadata
        """
        result = {
            'file_info': {},
            'module1': {},
            'module2': {
                'vulnerabilities': [],
                'heatmap': [],
                'summary': {}
            }
        }
        
        # Step 1: Module 1 - Code Representation
        try:
            ast_result = self.ast_generator.generate_ast(file_path, save_json=False)
            
            result['file_info'] = {
                'file_name': os.path.basename(file_path),
                'total_lines': 0,
                'functions': ast_result['statistics']['function_count']
            }
            
            result['module1'] = {
                'ast_nodes': ast_result['statistics']['total_nodes'],
                'functions': ast_result['statistics']['function_count']
            }
            
            # Build PDG
            translation_unit = self.ast_generator.parse_file(file_path)
            pdg = self.pdg_builder.build_pdg(translation_unit, ast_result)
            
            result['module1']['pdg_nodes'] = pdg.number_of_nodes()
            result['module1']['pdg_edges'] = pdg.number_of_edges()
            
        except Exception as e:
            return {'error': f'Module 1 failed: {str(e)}'}
        
        # Step 2: Module 2 - Vulnerability Detection
        try:
            # Extract features
            features = self.feature_extractor.extract_all_features(pdg)
            
            # Prepare for detection
            node_features = features['node_features']
            edge_list = list(pdg.edges())
            
            # Map node IDs to indices
            node_to_idx = {node: i for i, node in enumerate(pdg.nodes())}
            edge_index = [[node_to_idx[src], node_to_idx[dst]] for src, dst in edge_list]
            
            # Map node IDs to line numbers
            node_lines = {}
            for node_id, attrs in pdg.nodes(data=True):
                line = attrs.get('line', 0)
                if line:
                    node_lines[node_to_idx.get(node_id, -1)] = line
            
            # Run detection
            vulnerabilities = self.detector.detect(
                pdg, node_features, edge_index, node_lines
            )
            
            # Generate attention heatmap
            heatmap = self.detector.generate_attention_heatmap(
                pdg, node_features, edge_index
            )
            
            # Summary
            vuln_count = len([v for v in vulnerabilities if v.get('is_vulnerable')])
            
            result['module2'] = {
                'vulnerabilities': vulnerabilities[:20],  # Top 20
                'heatmap': heatmap[:100] if heatmap else [],
                'summary': {
                    'total_vulnerabilities': vuln_count,
                    'detection_method': 'graph_transformer',
                    'threshold': 0.5
                }
            }
            
        except Exception as e:
            result['module2'] = {
                'error': str(e),
                'vulnerabilities': [],
                'heatmap': [],
                'summary': {'total_vulnerabilities': 0}
            }
        
        return result

# Singleton
module2_service = Module2Service()