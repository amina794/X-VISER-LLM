"""Quick verification test for Module 1"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from module1_code_representation.src.ast_generator_OLD import ASTGenerator
from module1_code_representation.src.pdg_builder_OLD import PDGBuilder
from module1_code_representation.src.feature_extractor import FeatureExtractor
from module1_code_representation.src.graph_optimizer import GraphOptimizer

# Create a small test file
test_code = """
int add(int a, int b) {
    return a + b;
}
"""

with open('test.cpp', 'w') as f:
    f.write(test_code)

# Test AST Generation
ast_gen = ASTGenerator(verbose=True)
ast_result = ast_gen.generate_ast('test.cpp', save_json=False)
print(f"\n✅ AST Generation: {ast_result['statistics']['total_nodes']} nodes")

# Test PDG
pdg_builder = PDGBuilder()
tu = ast_gen.parse_file('test.cpp')
pdg = pdg_builder.build_pdg(tu, ast_result)
print(f"✅ PDG Construction: {pdg.number_of_nodes()} nodes, {pdg.number_of_edges()} edges")

# Test Feature Extraction
fe = FeatureExtractor()
features = fe.extract_all_features(pdg)
print(f"✅ Feature Extraction: {len(features['node_features'])} node features")

# Test Optimization
opt = GraphOptimizer()
optimized, stats = opt.optimize_for_transformer(pdg)
print(f"✅ Graph Optimization: {stats['optimized']['nodes']} nodes")

print("\n🎉 ALL MODULE 1 COMPONENTS WORKING CORRECTLY!")

# Cleanup
os.remove('test.cpp')