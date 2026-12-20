"""
Program Dependency Graph (PDG) Construction Module (FE-2)
Builds PDG encoding data-flow and control-flow dependencies
"""

import clang.cindex
from clang.cindex import CursorKind
import networkx as nx
import json
import os
from typing import Dict, List, Set, Tuple, Any
from collections import defaultdict

class PDGBuilder:
    """Build Program Dependency Graphs from parsed AST"""
    
    def __init__(self, verbose=False):
        self.verbose = verbose
        
    def build_pdg(self, translation_unit, ast_data: Dict) -> nx.DiGraph:
        """
        Build Program Dependency Graph from Clang AST
        
        Args:
            translation_unit: Clang TranslationUnit
            ast_data: Parsed AST data
            
        Returns:
            NetworkX directed graph representing PDG
        """
        pdg = nx.DiGraph()

        # FIXED: previously every walker below started from
        # translation_unit.cursor with NO file filtering, so the PDG for
        # a single small function ended up including every declaration
        # pulled in from its #include'd headers (stdio.h/stdlib.h/
        # string.h) too - hundreds to low-thousands of irrelevant nodes
        # per sample (confirmed: real-dataset average was ~345 nodes/
        # graph, versus the ~15-30 an actual function body should have).
        # This wasn't just a storage problem (checkpoint files scaling to
        # 100+ GB for the full ~98,800-sample dataset) - it also buried
        # the actual vulnerability logic in header boilerplate noise for
        # every single training example.
        # `translation_unit.spelling` is the path of the file that was
        # actually parsed (the temp file juliet_pipeline.py/
        # devign_pipeline.py/feature_extraction.py write the target
        # function into) - everything with a DIFFERENT file location came
        # from an #include and is now excluded.
        main_file = translation_unit.spelling

        # Add nodes from AST
        self._add_nodes_from_ast(pdg, translation_unit.cursor, main_file=main_file)
        
        # Add control flow edges
        self._add_control_flow_edges(pdg, translation_unit.cursor, main_file=main_file)
        
        # Add data flow edges
        self._add_data_flow_edges(pdg, translation_unit.cursor, main_file=main_file)
        
        # Add node attributes
        self._enrich_node_attributes(pdg)
        
        return pdg

    @staticmethod
    def _is_outside_main_file(cursor, main_file) -> bool:
        """True only when this cursor's location resolves to a DIFFERENT
        file than the one that was actually parsed - i.e. it came from an
        #include. A cursor with no location info (None) is kept rather
        than filtered out, since that's usually a compiler-synthesized
        node conceptually still part of the parsed file, not header
        content."""
        f = cursor.location.file
        return main_file is not None and f is not None and str(f) != main_file
    
    def _add_nodes_from_ast(self, graph: nx.DiGraph, cursor, parent_id=None, main_file=None):
        """Extract nodes from AST and add to graph"""
        node_id = cursor.hash
        
        # Determine node type
        node_type = self._classify_node(cursor)
        
        if node_type:
            graph.add_node(
                node_id,
                type=node_type,
                kind=str(cursor.kind),
                name=cursor.spelling or cursor.displayname,
                line=cursor.location.line,
                column=cursor.location.column,
                file=str(cursor.location.file) if cursor.location.file else None
            )
            
            # Add edge from parent
            if parent_id and parent_id in graph.nodes:
                graph.add_edge(parent_id, node_id, type='AST_CHILD')
                
            # Recursively process children - skipping any that resolve to
            # an #include'd header rather than the actual parsed file.
            for child in cursor.get_children():
                if self._is_outside_main_file(child, main_file):
                    continue
                self._add_nodes_from_ast(graph, child, node_id, main_file)
    
    def _classify_node(self, cursor) -> str:
        """Classify cursor into node type"""
        classification = {
            # Function related
            CursorKind.FUNCTION_DECL: 'FUNCTION_DECL',
            CursorKind.FUNCTION_TEMPLATE: 'FUNCTION_DECL',
            CursorKind.CXX_METHOD: 'FUNCTION_DECL',
            
            # Variable related
            CursorKind.VAR_DECL: 'VAR_DECL',
            CursorKind.PARM_DECL: 'VAR_DECL',
            CursorKind.FIELD_DECL: 'VAR_DECL',
            
            # Statement related
            CursorKind.COMPOUND_STMT: 'STATEMENT',
            CursorKind.IF_STMT: 'CONTROL_FLOW',
            CursorKind.FOR_STMT: 'CONTROL_FLOW',
            CursorKind.WHILE_STMT: 'CONTROL_FLOW',
            CursorKind.DO_STMT: 'CONTROL_FLOW',
            CursorKind.SWITCH_STMT: 'CONTROL_FLOW',
            CursorKind.CASE_STMT: 'CONTROL_FLOW',
            CursorKind.RETURN_STMT: 'CONTROL_FLOW',
            CursorKind.BREAK_STMT: 'CONTROL_FLOW',
            CursorKind.CONTINUE_STMT: 'CONTROL_FLOW',
            
            # Expression related
            CursorKind.CALL_EXPR: 'CALL_EXPR',
            CursorKind.BINARY_OPERATOR: 'EXPRESSION',
            CursorKind.UNARY_OPERATOR: 'EXPRESSION',
            CursorKind.DECL_REF_EXPR: 'VAR_REF',
            CursorKind.MEMBER_REF_EXPR: 'VAR_REF',
            CursorKind.ARRAY_SUBSCRIPT_EXPR: 'EXPRESSION',
            
            # Declaration related
            CursorKind.STRUCT_DECL: 'TYPE_DECL',
            CursorKind.CLASS_DECL: 'TYPE_DECL',
            CursorKind.ENUM_DECL: 'TYPE_DECL',
            CursorKind.TYPEDEF_DECL: 'TYPE_DECL',
            CursorKind.NAMESPACE: 'NAMESPACE',
        }
        
        return classification.get(cursor.kind, 'OTHER')
    
    def _add_control_flow_edges(self, graph: nx.DiGraph, cursor, parent_cf=None, main_file=None):
        """Add control flow dependencies"""
        if cursor.kind in [CursorKind.IF_STMT, CursorKind.FOR_STMT, 
                           CursorKind.WHILE_STMT, CursorKind.SWITCH_STMT]:
            # This node is a control flow branch
            node_id = cursor.hash
            if node_id in graph.nodes:
                graph.nodes[node_id]['is_control'] = True
            
            # Connect to parent control flow
            if parent_cf and parent_cf in graph.nodes and node_id in graph.nodes:
                graph.add_edge(parent_cf, node_id, type='CONTROL_FLOW')
                
            # Recurse with this as parent - same header-exclusion filter
            # as _add_nodes_from_ast (see build_pdg's comment)
            for child in cursor.get_children():
                if self._is_outside_main_file(child, main_file):
                    continue
                self._add_control_flow_edges(graph, child, node_id, main_file)
        else:
            # Regular node
            node_id = cursor.hash
            if parent_cf and node_id in graph.nodes and parent_cf in graph.nodes:
                graph.add_edge(parent_cf, node_id, type='CONTROL_DEPENDENCE')
                
            for child in cursor.get_children():
                if self._is_outside_main_file(child, main_file):
                    continue
                self._add_control_flow_edges(graph, child, parent_cf, main_file)
    
    def _add_data_flow_edges(self, graph: nx.DiGraph, cursor, main_file=None):
        """Add data flow dependencies"""
        # Track variable definitions and uses
        def_collector = defaultdict(list)
        use_collector = defaultdict(list)
        
        def collect_defs_uses(node_cursor):
            if node_cursor.kind == CursorKind.VAR_DECL:
                var_name = node_cursor.spelling
                if var_name:
                    def_collector[var_name].append(node_cursor.hash)
            elif node_cursor.kind in [CursorKind.DECL_REF_EXPR, CursorKind.MEMBER_REF_EXPR]:
                var_name = node_cursor.spelling
                if var_name:
                    use_collector[var_name].append(node_cursor.hash)
                    
            for child in node_cursor.get_children():
                if self._is_outside_main_file(child, main_file):
                    continue
                collect_defs_uses(child)
                
        collect_defs_uses(cursor)
        
        # Add data flow edges between defs and uses
        for var_name, def_nodes in def_collector.items():
            use_nodes = use_collector.get(var_name, [])
            for def_node in def_nodes:
                for use_node in use_nodes:
                    if def_node in graph.nodes and use_node in graph.nodes:
                        # Only add if use comes after def
                        def_line = graph.nodes[def_node].get('line', 0)
                        use_line = graph.nodes[use_node].get('line', 0)
                        if use_line >= def_line:
                            graph.add_edge(def_node, use_node, 
                                         type='DATA_FLOW',
                                         variable=var_name)
    
    def _enrich_node_attributes(self, graph: nx.DiGraph):
        """Add additional attributes to nodes"""
        for node_id in graph.nodes:
            attrs = graph.nodes[node_id]
            
            # Calculate degree
            attrs['in_degree'] = graph.in_degree(node_id)
            attrs['out_degree'] = graph.out_degree(node_id)
            
            # Count edge types
            edge_types = defaultdict(int)
            for _, _, edge_data in graph.in_edges(node_id, data=True):
                edge_types[f"in_{edge_data.get('type', 'unknown')}"] += 1
            for _, _, edge_data in graph.out_edges(node_id, data=True):
                edge_types[f"out_{edge_data.get('type', 'unknown')}"] += 1
                
            attrs.update(edge_types)
    
    def save_pdg(self, pdg: nx.DiGraph, output_path: str):
        """Save PDG to file"""
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Convert to serializable format
        data = {
            'nodes': [],
            'edges': [],
            'statistics': {
                'num_nodes': pdg.number_of_nodes(),
                'num_edges': pdg.number_of_edges(),
                'is_directed': pdg.is_directed(),
                'density': nx.density(pdg)
            }
        }
        
        # Add nodes
        for node_id, attrs in pdg.nodes(data=True):
            node_data = {
                'id': str(node_id),
                **{k: str(v) if not isinstance(v, (int, float, bool, type(None))) else v 
                   for k, v in attrs.items()}
            }
            data['nodes'].append(node_data)
            
        # Add edges
        for src, dst, attrs in pdg.edges(data=True):
            edge_data = {
                'source': str(src),
                'target': str(dst),
                **{k: str(v) if not isinstance(v, (int, float, bool, type(None))) else v 
                   for k, v in attrs.items()}
            }
            data['edges'].append(edge_data)
        
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2)
            
        print(f"[PDG] Saved to: {output_path}")
        print(f"[PDG] Nodes: {data['statistics']['num_nodes']}, Edges: {data['statistics']['num_edges']}")
        
        return data