"""
AST Generation Module (FE-1)
Parses C/C++ code into Abstract Syntax Trees using Clang/LLVM
"""

import clang.cindex
from clang.cindex import CursorKind, Index, TranslationUnit
import json
import os
from typing import Dict, List, Any, Optional
from pathlib import Path

# Set Clang library path for Windows
# Adjust this path based on your LLVM installation
import os as _os; _lib = _os.environ.get("CLANG_LIBRARY_FILE") or r"C:\Program Files\LLVM\bin\libclang.dll"
if not clang.cindex.Config.loaded: clang.cindex.Config.set_library_file(_lib)

class ASTGenerator:
    """Generate Abstract Syntax Trees from C/C++ source code"""
    
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.index = Index.create()
        self.parsed_asts = {}
        
    def parse_file(self, file_path: str) -> TranslationUnit:
        """
        Parse a single C/C++ file using Clang
        
        Args:
            file_path: Path to the source file
            
        Returns:
            Clang TranslationUnit object
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Source file not found: {file_path}")
            
        # Parse with C++17 support for .cpp files, C11 for .c files
        if file_path.endswith(('.cpp', '.hpp', '.cc', '.cxx')):
            args = ['-std=c++17', '-I./', '-I"C:/Program Files/LLVM/include"', '-DNDEBUG']
        else:
            args = ['-std=c11', '-I./', '-I"C:/Program Files/LLVM/include"', '-DNDEBUG']
            
        try:
            translation_unit = self.index.parse(file_path, args=args)
            
            if self.verbose:
                print(f"[AST] Parsed {file_path}")
                print(f"[AST] Diagnostics: {len(translation_unit.diagnostics)} issues")
                for diag in translation_unit.diagnostics:
                    if diag.severity >= clang.cindex.Diagnostic.Error:
                        print(f"  ERROR: {diag.spelling}")
                        
            return translation_unit
            
        except Exception as e:
            print(f"Error parsing {file_path}: {str(e)}")
            raise
    
    def get_node_info(self, cursor, depth=0) -> Dict[str, Any]:
        """
        Extract information from a Clang AST cursor node
        
        Args:
            cursor: Clang cursor object
            depth: Current depth in AST
            
        Returns:
            Dictionary with node information
        """
        node_info = {
            'kind': str(cursor.kind),
            'kind_id': cursor.kind.value,
            'spelling': cursor.spelling,
            'display_name': cursor.displayname,
            'location': {
                'file': str(cursor.location.file) if cursor.location.file else None,
                'line': cursor.location.line,
                'column': cursor.location.column
            },
            'extent': {
                'start_line': cursor.extent.start.line if cursor.extent.start.file else None,
                'end_line': cursor.extent.end.line if cursor.extent.end.file else None,
            },
            'type': str(cursor.type.kind) if hasattr(cursor, 'type') else None,
            'type_spelling': cursor.type.spelling if hasattr(cursor, 'type') else None,
            'children': [],
            'depth': depth
        }
        
        # Add specific information based on node type
        if cursor.kind == CursorKind.FUNCTION_DECL:
            node_info['return_type'] = cursor.result_type.spelling if hasattr(cursor, 'result_type') else None
            node_info['is_variadic'] = cursor.type.is_function_variadic() if hasattr(cursor.type, 'is_function_variadic') else False
            
        elif cursor.kind == CursorKind.VAR_DECL:
            node_info['storage_class'] = str(cursor.storage_class) if hasattr(cursor, 'storage_class') else None
            
        elif cursor.kind == CursorKind.CALL_EXPR:
            node_info['called_function'] = cursor.spelling
            
        return node_info
    
    def traverse_ast(self, cursor, current_depth=0, max_depth=50) -> Optional[Dict]:
        """
        Traverse AST recursively and build tree structure
        
        Args:
            cursor: Current AST cursor
            current_depth: Current depth level
            max_depth: Maximum depth to traverse
            
        Returns:
            Dictionary representation of AST node with children
        """
        if current_depth > max_depth:
            return None
            
        # Skip certain cursor types for cleaner AST
        skip_kinds = [
            CursorKind.UNEXPOSED_EXPR,
            CursorKind.UNEXPOSED_DECL,
        ]
        
        if cursor.kind in skip_kinds:
            node = None
        else:
            node = self.get_node_info(cursor, current_depth)
        
        # Process children
        children = []
        for child in cursor.get_children():
            child_node = self.traverse_ast(child, current_depth + 1, max_depth)
            if child_node:
                children.append(child_node)
                
        if node:
            if children:
                node['children'] = children
            node['child_count'] = len(children)
            
        return node
    
    def extract_function_nodes(self, ast_tree: Dict) -> List[Dict]:
        """
        Extract function declarations from AST
        
        Args:
            ast_tree: AST dictionary
            
        Returns:
            List of function node dictionaries
        """
        functions = []
        
        def find_functions(node):
            if 'FUNCTION_DECL' in node.get('kind', ''):
                functions.append({
                    'name': node.get('spelling', ''),
                    'display_name': node.get('display_name', ''),
                    'return_type': node.get('return_type', ''),
                    'location': node.get('location', {}),
                    'extent': node.get('extent', {}),
                    'is_variadic': node.get('is_variadic', False),
                    'child_count': node.get('child_count', 0)
                })
            
            for child in node.get('children', []):
                find_functions(child)
                
        find_functions(ast_tree)
        return functions
    
    def generate_ast(self, file_path: str, save_json: bool = True) -> Dict[str, Any]:
        """
        Main function to generate complete AST for a file
        
        Args:
            file_path: Path to source file
            save_json: Whether to save AST as JSON
            
        Returns:
            Dictionary with AST data and metadata
        """
        print(f"\n{'='*60}")
        print(f"[AST Generation] Processing: {os.path.basename(file_path)}")
        print(f"{'='*60}")
        
        # Parse the file
        translation_unit = self.parse_file(file_path)
        
        # Traverse AST from root
        ast_tree = self.traverse_ast(translation_unit.cursor)
        
        # Extract functions
        functions = self.extract_function_nodes(ast_tree) if ast_tree else []
        
        # Calculate statistics
        def count_nodes(node, counter=[0]):
            counter[0] += 1
            for child in node.get('children', []):
                count_nodes(child, counter)
            return counter[0]
            
        total_nodes = count_nodes(ast_tree, [0]) if ast_tree else 0
        
        # Create result
        result = {
            'file_path': str(file_path),
            'file_name': os.path.basename(file_path),
            'language': 'C++' if file_path.endswith(('.cpp', '.hpp', '.cc')) else 'C',
            'ast_tree': ast_tree,
            'functions': functions,
            'statistics': {
                'total_nodes': total_nodes,
                'function_count': len(functions),
                'max_depth': self._get_max_depth(ast_tree) if ast_tree else 0
            },
            'translation_unit_diagnostics': len(translation_unit.diagnostics)
        }
        
        # Save AST to JSON if requested
        if save_json:
            output_path = os.path.join(
                os.path.dirname(os.path.dirname(__file__)),
                'output',
                f"{os.path.splitext(os.path.basename(file_path))[0]}_ast.json"
            )
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            # Remove full children details to reduce file size
            light_result = {k: v for k, v in result.items() if k != 'ast_tree'}
            light_result['ast_summary'] = {
                'root_kind': ast_tree.get('kind') if ast_tree else None,
                'total_nodes': total_nodes,
                'functions': [f['name'] for f in functions]
            }
            
            # Save full AST separately if needed
            with open(output_path, 'w') as f:
                json.dump(result, f, indent=2, default=str)
            print(f"[AST] Saved to: {output_path}")
            
        self.parsed_asts[file_path] = result
        return result
    
    def _get_max_depth(self, node, current_depth=0) -> int:
        """Calculate maximum depth of AST"""
        if not node:
            return current_depth
            
        max_child_depth = current_depth
        for child in node.get('children', []):
            child_depth = self._get_max_depth(child, current_depth + 1)
            max_child_depth = max(max_child_depth, child_depth)
            
        return max_child_depth
    
    def get_ast_statistics(self) -> Dict:
        """Get aggregate statistics from all parsed ASTs"""
        total_nodes = sum(ast['statistics']['total_nodes'] for ast in self.parsed_asts.values())
        total_functions = sum(ast['statistics']['function_count'] for ast in self.parsed_asts.values())
        
        return {
            'files_processed': len(self.parsed_asts),
            'total_ast_nodes': total_nodes,
            'total_functions': total_functions,
            'average_nodes_per_file': total_nodes / len(self.parsed_asts) if self.parsed_asts else 0
        }
