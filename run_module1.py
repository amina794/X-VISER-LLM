"""
Module 1 Runner: Code Representation and Graph Construction
Complete pipeline to process C/C++ source code into graph representations
"""

import os
import sys
import json
import time
from pathlib import Path

# Add to Python path
sys.path.insert(0, os.path.dirname(__file__))

from module1_code_representation.config import Config
from module1_code_representation.src.ast_generator_OLD import ASTGenerator
from module1_code_representation.src.pdg_builder_OLD import PDGBuilder
from module1_code_representation.src.feature_extractor import FeatureExtractor
from module1_code_representation.src.graph_optimizer import GraphOptimizer
from module1_code_representation.src.context_preserver import ContextPreserver

class Module1Pipeline:
    """
    Complete Module 1 Pipeline
    C/C++ Source Code → AST → PDG → Features → Optimized Graph + Context
    """
    
    def __init__(self):
        Config.create_directories()
        self.ast_generator = ASTGenerator(verbose=True)
        self.pdg_builder = PDGBuilder(verbose=True)
        self.feature_extractor = FeatureExtractor(embedding_dim=Config.NODE_FEATURE_DIM)
        self.graph_optimizer = GraphOptimizer(
            max_nodes=Config.MAX_PDG_NODES
        )
        self.context_preserver = ContextPreserver()
        
        self.results = {}
        
    def create_sample_code(self):
        """Create sample C/C++ files for testing"""
        samples = {
            'buffer_overflow.c': '''
#include <stdio.h>
#include <string.h>

void vulnerable_function(char* user_input) {
    char buffer[10];
    // Vulnerable: no bounds checking
    strcpy(buffer, user_input);
    printf("Buffer contains: %s\\n", buffer);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <input>\\n", argv[0]);
        return 1;
    }
    vulnerable_function(argv[1]);
    return 0;
}
''',
            'sample_program.cpp': '''
#include <iostream>
#include <cstring>

class DataProcessor {
private:
    char* data;
    size_t size;
    
public:
    DataProcessor(const char* input) {
        size = strlen(input);
        data = new char[size + 1];
        strcpy(data, input);
    }
    
    ~DataProcessor() {
        delete[] data;
    }
    
    void process() {
        // Potential vulnerability: access beyond bounds
        for (size_t i = 0; i <= size; i++) {
            std::cout << data[i];
        }
    }
    
    void display() const {
        std::cout << "Data: " << data << std::endl;
    }
};

int main() {
    DataProcessor dp("Hello, World!");
    dp.process();
    dp.display();
    return 0;
}
'''
        }
        
        sample_dir = Config.SAMPLE_CODE_DIR
        os.makedirs(sample_dir, exist_ok=True)
        
        for filename, content in samples.items():
            filepath = os.path.join(sample_dir, filename)
            with open(filepath, 'w') as f:
                f.write(content.strip())
            print(f"[Sample] Created: {filepath}")
            
        return sample_dir
    
    def process_file(self, file_path: str) -> dict:
        """
        Process a single C/C++ file through the complete pipeline
        
        Steps:
        1. Generate AST
        2. Build PDG
        3. Extract features
        4. Optimize graph
        5. Preserve context
        """
        print(f"\n{'#'*60}")
        print(f"# Processing: {os.path.basename(file_path)}")
        print(f"{'#'*60}")
        
        file_result = {
            'file_path': file_path,
            'stages': {},
            'timing': {}
        }
        
        try:
            # Stage 1: AST Generation (FE-1)
            t0 = time.time()
            ast_result = self.ast_generator.generate_ast(file_path, save_json=True)
            t1 = time.time()
            file_result['stages']['ast'] = {
                'status': 'success',
                'nodes': ast_result['statistics']['total_nodes'],
                'functions': ast_result['statistics']['function_count']
            }
            file_result['timing']['ast_generation'] = t1 - t0
            
            # Stage 2: PDG Construction (FE-2)
            t0 = time.time()
            translation_unit = self.ast_generator.parse_file(file_path)
            pdg = self.pdg_builder.build_pdg(translation_unit, ast_result)
            t1 = time.time()
            
            pdg_path = os.path.join(Config.OUTPUT_DIR, 
                                   f"{Path(file_path).stem}_pdg.json")
            pdg_data = self.pdg_builder.save_pdg(pdg, pdg_path)
            
            file_result['stages']['pdg'] = {
                'status': 'success',
                'nodes': pdg.number_of_nodes(),
                'edges': pdg.number_of_edges(),
                'density': pdg_data['statistics']['density']
            }
            file_result['timing']['pdg_construction'] = t1 - t0
            
            # Stage 3: Feature Extraction (FE-3)
            t0 = time.time()
            features = self.feature_extractor.extract_all_features(pdg)
            t1 = time.time()
            
            feature_path = os.path.join(Config.OUTPUT_DIR,
                                       f"{Path(file_path).stem}_features.json")
            # Save feature stats (not full arrays)
            feature_stats = {
                'num_nodes_with_features': len(features['node_features']),
                'num_edges_with_features': len(features['edge_features']),
                'embedding_dim': self.feature_extractor.embedding_dim,
                'graph_embedding_shape': list(features['graph_embedding'].shape),
                'statistics': features['statistics']
            }
            with open(feature_path, 'w') as f:
                json.dump(feature_stats, f, indent=2, default=str)
            
            file_result['stages']['features'] = {
                'status': 'success',
                **feature_stats
            }
            file_result['timing']['feature_extraction'] = t1 - t0
            
            # Stage 4: Graph Optimization (FE-4)
            t0 = time.time()
            optimized_pdg, opt_stats = self.graph_optimizer.optimize_for_transformer(pdg)
            t1 = time.time()
            
            opt_path = os.path.join(Config.OUTPUT_DIR,
                                   f"{Path(file_path).stem}_optimized.json")
            opt_info = {
                'original': opt_stats['original'],
                'optimized': opt_stats['optimized'],
                'reduction': opt_stats['reduction']
            }
            with open(opt_path, 'w') as f:
                json.dump(opt_info, f, indent=2)
            
            file_result['stages']['optimization'] = {
                'status': 'success',
                **opt_info
            }
            file_result['timing']['graph_optimization'] = t1 - t0
            
            # Store PDG for context preservation
            file_result['pdg'] = pdg
            file_result['ast_result'] = ast_result
            
        except Exception as e:
            print(f"[ERROR] Failed to process {file_path}: {str(e)}")
            file_result['error'] = str(e)
        
        self.results[file_path] = file_result
        return file_result
    
    def run_pipeline(self, input_path: str = None):
        """
        Run complete Module 1 pipeline
        
        Args:
            input_path: Path to file or directory of C/C++ files
        """
        print("\n" + "="*70)
        print("X-VISER MODULE 1: Code Representation & Graph Construction")
        print("="*70)
        
        # Setup
        self.create_sample_code()
        
        # Determine input files
        if input_path is None:
            input_path = Config.SAMPLE_CODE_DIR
        
        files_to_process = []
        if os.path.isfile(input_path):
            if input_path.endswith(tuple(Config.SUPPORTED_EXTENSIONS)):
                files_to_process.append(input_path)
        elif os.path.isdir(input_path):
            for root, dirs, files in os.walk(input_path):
                for file in files:
                    if file.endswith(tuple(Config.SUPPORTED_EXTENSIONS)):
                        files_to_process.append(os.path.join(root, file))
        
        print(f"\n[Pipeline] Found {len(files_to_process)} files to process")
        
        # Process each file
        for file_path in files_to_process:
            try:
                result = self.process_file(file_path)
                if 'error' not in result:
                    print(f"  ✓ {os.path.basename(file_path)} - Success")
                else:
                    print(f"  ✗ {os.path.basename(file_path)} - Failed: {result['error']}")
            except Exception as e:
                print(f"  ✗ {os.path.basename(file_path)} - Exception: {str(e)}")
        
        # Generate summary report
        self.generate_summary()
    
    def generate_summary(self):
        """Generate summary report of Module 1 execution"""
        summary = {
            'module': 'Module 1 - Code Representation & Graph Construction',
            'total_files_processed': len(self.results),
            'successful': sum(1 for r in self.results.values() if 'error' not in r),
            'failed': sum(1 for r in self.results.values() if 'error' in r),
            'file_details': {},
            'aggregate_metrics': {
                'total_ast_nodes': 0,
                'total_pdg_nodes': 0,
                'total_pdg_edges': 0,
                'total_processing_time': 0
            }
        }
        
        for file_path, result in self.results.items():
            filename = os.path.basename(file_path)
            summary['file_details'][filename] = {
                'status': 'success' if 'error' not in result else 'failed',
                'stages': result.get('stages', {}),
                'timing': result.get('timing', {})
            }
            
            if 'stages' in result:
                summary['aggregate_metrics']['total_ast_nodes'] += \
                    result['stages'].get('ast', {}).get('nodes', 0)
                summary['aggregate_metrics']['total_pdg_nodes'] += \
                    result['stages'].get('pdg', {}).get('nodes', 0)
                summary['aggregate_metrics']['total_pdg_edges'] += \
                    result['stages'].get('pdg', {}).get('edges', 0)
                
            if 'timing' in result:
                summary['aggregate_metrics']['total_processing_time'] += \
                    sum(result['timing'].values())
        
        # Save summary
        summary_path = os.path.join(Config.OUTPUT_DIR, 'module1_summary.json')
        with open(summary_path, 'w') as f:
            json.dump(summary, f, indent=2, default=str)
        
        # Print summary
        print(f"\n{'='*70}")
        print("MODULE 1 SUMMARY")
        print(f"{'='*70}")
        print(f"Files processed: {summary['total_files_processed']}")
        print(f"Successful: {summary['successful']}")
        print(f"Failed: {summary['failed']}")
        print(f"Total AST nodes: {summary['aggregate_metrics']['total_ast_nodes']}")
        print(f"Total PDG nodes: {summary['aggregate_metrics']['total_pdg_nodes']}")
        print(f"Total PDG edges: {summary['aggregate_metrics']['total_pdg_edges']}")
        print(f"Total processing time: {summary['aggregate_metrics']['total_processing_time']:.2f}s")
        print(f"\nSummary saved to: {summary_path}")
        print(f"Output files in: {Config.OUTPUT_DIR}")

def main():
    pipeline = Module1Pipeline()
    
    # You can specify a custom input path
    # pipeline.run_pipeline("path/to/your/code")
    
    # Or use sample files
    pipeline.run_pipeline()

if __name__ == "__main__":
    main()