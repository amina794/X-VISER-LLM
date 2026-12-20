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
        
        # Add nodes from AST
        self._add_nodes_from_ast(pdg, translation_unit.cursor)
        
        # Add control flow edges
        self._add_control_flow_edges(pdg, translation_unit.cursor)
        
        # Add data flow edges
        self._add_data_flow_edges(pdg, translation_unit.cursor)
        
        # Add node attributes
        self._enrich_node_attributes(pdg)
        
        return pdg
    
    def _add_nodes_from_ast(self, graph: nx.DiGraph, cursor, parent_id=None):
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
                
            # Recursively process children
            for child in cursor.get_children():
                self._add_nodes_from_ast(graph, child, node_id)
    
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
    
    def _add_control_flow_edges(self, graph: nx.DiGraph, cursor, parent_cf=None):
        """Add control flow dependencies"""
        if cursor.kind in [CursorKind.IF_STMT, CursorKind.FOR_STMT, 
                           CursorKind.WHILE_STMT, CursorKind.SWITCH_STMT]:
            # This node is a control flow branch
            node_id = cursor.hash
            graph.nodes[node_id]['is_control'] = True
            
            # Connect to parent control flow
            if parent_cf and parent_cf in graph.nodes:
                graph.add_edge(parent_cf, node_id, type='CONTROL_FLOW')
                
            # Recurse with this as parent
            for child in cursor.get_children():
                self._add_control_flow_edges(graph, child, node_id)
        else:
            # Regular node
            node_id = cursor.hash
            if parent_cf and node_id in graph.nodes and parent_cf in graph.nodes:
                graph.add_edge(parent_cf, node_id, type='CONTROL_DEPENDENCE')
                
            for child in cursor.get_children():
                self._add_control_flow_edges(graph, child, parent_cf)
    
    def _add_data_flow_edges(self, graph: nx.DiGraph, cursor):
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