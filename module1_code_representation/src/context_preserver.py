"""
Code Context Preservation Module (FE-5)
Maintains surrounding contextual information for patch generation
"""

import json
import os
from typing import Dict, List, Any, Optional, Set
from collections import defaultdict

class ContextPreserver:
    """Preserve contextual information from source code"""
    
    def __init__(self, context_window: int = 10):
        self.context_window = context_window
        self.contexts = {}
        
    def extract_context(self, file_path: str, vulnerable_lines: List[int], 
                       ast_data: Dict, pdg: Any) -> Dict[str, Any]:
        """
        Extract context around vulnerable code regions
        
        Args:
            file_path: Path to source file
            vulnerable_lines: Line numbers of vulnerabilities
            ast_data: AST data
            pdg: Program Dependency Graph
            
        Returns:
            Dictionary with contextual information
        """
        # Read source code
        with open(file_path, 'r') as f:
            source_lines = f.readlines()
        
        contexts = {}
        
        for line_num in vulnerable_lines:
            # Get surrounding lines
            start_line = max(0, line_num - self.context_window - 1)
            end_line = min(len(source_lines), line_num + self.context_window)
            
            context = {
                'vulnerable_line': line_num,
                'vulnerable_code': source_lines[line_num - 1].strip() if line_num <= len(source_lines) else '',
                'preceding_context': source_lines[start_line:line_num - 1],
                'succeeding_context': source_lines[line_num:end_line],
                'full_context': ''.join(source_lines[start_line:end_line])
            }
            
            # Extract function context
            function_context = self._get_function_context(ast_data, line_num, source_lines)
            if function_context:
                context['function_context'] = function_context
            
            # Extract variable context from PDG
            variable_context = self._get_variable_context(pdg, line_num)
            if variable_context:
                context['variable_context'] = variable_context
            
            # Extract dependency context
            dep_context = self._get_dependency_context(pdg, line_num)
            if dep_context:
                context['dependency_context'] = dep_context
            
            contexts[line_num] = context
        
        self.contexts[file_path] = contexts
        return contexts
    
    def _get_function_context(self, ast_data: Dict, line_num: int, 
                            source_lines: List[str]) -> Optional[Dict]:
        """Extract containing function context"""
        if not ast_data or 'functions' not in ast_data:
            return None
        
        for func in ast_data['functions']:
            start_line = func.get('extent', {}).get('start_line', 0)
            end_line = func.get('extent', {}).get('end_line', 0)
            
            if start_line <= line_num <= end_line:
                return {
                    'function_name': func.get('name', ''),
                    'return_type': func.get('return_type', ''),
                    'start_line': start_line,
                    'end_line': end_line,
                    'function_signature': source_lines[start_line-1].strip() if start_line > 0 else '',
                    'parameters': self._extract_parameters(func, ast_data)
                }
        
        return None
    
    def _extract_parameters(self, func: Dict, ast_data: Dict) -> List[Dict]:
        """Extract function parameters"""
        parameters = []
        # This would need deeper AST traversal
        return parameters
    
    def _get_variable_context(self, pdg, line_num: int) -> Optional[Dict]:
        """Extract variables relevant to vulnerable line"""
        variables = {
            'defined': [],
            'used': [],
            'modified': []
        }
        
        if not pdg:
            return variables
        
        # Find nodes at or near the vulnerable line
        for node_id, attrs in pdg.nodes(data=True):
            node_line = attrs.get('line', 0)
            if abs(node_line - line_num) <= self.context_window:
                node_type = attrs.get('type', '')
                node_name = attrs.get('name', '')
                
                if node_type == 'VAR_DECL' and node_name:
                    variables['defined'].append({
                        'name': node_name,
                        'line': node_line,
                        'type': attrs.get('type_spelling', '')
                    })
                elif node_type == 'VAR_REF' and node_name:
                    variables['used'].append({
                        'name': node_name,
                        'line': node_line
                    })
        
        return variables
    
    def _get_dependency_context(self, pdg, line_num: int) -> Optional[Dict]:
        """Extract dependency information"""
        dependencies = {
            'control_dependencies': [],
            'data_dependencies': [],
            'dependent_on': [],
            'depends_upon': []
        }
        
        if not pdg:
            return dependencies
        
        for src, dst, attrs in pdg.edges(data=True):
            src_line = pdg.nodes[src].get('line', 0) if src in pdg.nodes else 0
            dst_line = pdg.nodes[dst].get('line', 0) if dst in pdg.nodes else 0
            
            if abs(dst_line - line_num) <= self.context_window:
                edge_type = attrs.get('type', '')
                dep_info = {
                    'source_line': src_line,
                    'edge_type': edge_type,
                    'variable': attrs.get('variable', None)
                }
                
                if 'CONTROL' in edge_type:
                    dependencies['control_dependencies'].append(dep_info)
                elif 'DATA' in edge_type:
                    dependencies['data_dependencies'].append(dep_info)
        
        return dependencies
    
    def save_context(self, file_path: str, output_path: str):
        """Save preserved context to file"""
        if file_path in self.contexts:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            context_data = {
                'file_path': file_path,
                'contexts': {},
                'metadata': {
                    'context_window': self.context_window,
                    'num_vulnerable_regions': len(self.contexts[file_path])
                }
            }
            
            for line_num, context in self.contexts[file_path].items():
                # Convert to serializable format
                serializable_context = {}
                for k, v in context.items():
                    if isinstance(v, list):
                        serializable_context[k] = [str(item) for item in v]
                    elif isinstance(v, (dict, str, int, float, bool, type(None))):
                        serializable_context[k] = v
                    else:
                        serializable_context[k] = str(v)
                
                context_data['contexts'][str(line_num)] = serializable_context
            
            with open(output_path, 'w') as f:
                json.dump(context_data, f, indent=2)
            
            print(f"[Context] Saved to: {output_path}")
    
    def get_context_summary(self, file_path: str) -> Dict:
        """Get summary of preserved contexts"""
        if file_path not in self.contexts:
            return {}
        
        contexts = self.contexts[file_path]
        total_functions = set()
        
        for ctx in contexts.values():
            if 'function_context' in ctx:
                total_functions.add(ctx['function_context']['function_name'])
        
        return {
            'file_path': file_path,
            'vulnerable_regions': len(contexts),
            'affected_functions': list(total_functions),
            'context_window': self.context_window
        }