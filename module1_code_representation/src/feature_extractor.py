"""
Feature Extraction & Embedding Module (FE-3)
Extracts node/edge features and generates semantic embeddings
"""

import numpy as np
import networkx as nx
from typing import Dict, List, Tuple, Any
import json
import os
from collections import Counter

class FeatureExtractor:
    """Extract features from code graphs for ML processing"""
    
    # Vocabulary of operators and keywords
    OPERATORS = {'+', '-', '*', '/', '%', '++', '--', '==', '!=', '<', '>', 
                 '<=', '>=', '&&', '||', '!', '&', '|', '^', '~', '<<', '>>',
                 '=', '+=', '-=', '*=', '/=', '%='}
    
    KEYWORDS = {'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default',
                'return', 'break', 'continue', 'goto', 'struct', 'class', 'enum',
                'typedef', 'namespace', 'using', 'public', 'private', 'protected',
                'virtual', 'static', 'const', 'volatile', 'void', 'int', 'char',
                'float', 'double', 'bool', 'auto', 'sizeof', 'new', 'delete'}
    
    def __init__(self, embedding_dim: int = 256):
        self.embedding_dim = embedding_dim
        self.node_type_vocab = {}
        self.operator_vocab = {}
        self.keyword_vocab = {}
        self._init_vocabularies()
    
    def _init_vocabularies(self):
        """Initialize vocabularies for encoding"""
        node_types = ['FUNCTION_DECL', 'VAR_DECL', 'STATEMENT', 'CONTROL_FLOW',
                     'CALL_EXPR', 'EXPRESSION', 'VAR_REF', 'TYPE_DECL', 
                     'NAMESPACE', 'OTHER']
        for i, nt in enumerate(node_types):
            self.node_type_vocab[nt] = i + 1  # 0 reserved for unknown
            
        for i, op in enumerate(sorted(self.OPERATORS)):
            self.operator_vocab[op] = i + 1
            
        for i, kw in enumerate(sorted(self.KEYWORDS)):
            self.keyword_vocab[kw] = i + 1
    
    def extract_node_features(self, graph: nx.DiGraph) -> Dict[int, np.ndarray]:
        """
        Extract feature vectors for each node in graph
        
        Features include:
        - Node type encoding
        - Structural features (degree, centrality)
        - Code-specific features (line number, function membership)
        
        Returns:
            Dictionary mapping node_id to feature vector
        """
        node_features = {}
        
        # Calculate graph-level metrics
        in_degree = dict(graph.in_degree())
        out_degree = dict(graph.out_degree())
        
        try:
            # Centrality measures (may fail for disconnected graphs)
            betweenness = nx.betweenness_centrality(graph) if graph.number_of_nodes() > 1 else {}
            pagerank = nx.pagerank(graph) if graph.number_of_nodes() > 0 else {}
        except:
            betweenness = {}
            pagerank = {}
        
        for node_id in graph.nodes:
            features = []
            attrs = graph.nodes[node_id]
            
            # Feature 1-10: Node type one-hot encoding
            node_type = attrs.get('type', 'OTHER')
            type_encoding = np.zeros(10)
            if node_type in self.node_type_vocab:
                type_encoding[self.node_type_vocab[node_type] - 1] = 1
            features.extend(type_encoding)
            
            # Feature 11: Normalized line number
            line = attrs.get('line', 0)
            features.append(min(line / 10000, 1.0) if line else 0)
            
            # Feature 12: In-degree
            features.append(min(in_degree.get(node_id, 0) / 100, 1.0))
            
            # Feature 13: Out-degree
            features.append(min(out_degree.get(node_id, 0) / 100, 1.0))
            
            # Feature 14: Betweenness centrality
            features.append(betweenness.get(node_id, 0))
            
            # Feature 15: PageRank
            features.append(pagerank.get(node_id, 0))
            
            # Feature 16: Is control flow node
            features.append(1.0 if attrs.get('is_control', False) else 0.0)
            
            # Feature 17: Has data flow edges
            has_data_flow = any(
                'DATA_FLOW' in str(attrs.get(k, '')) 
                for k in attrs.keys()
            )
            features.append(1.0 if has_data_flow else 0.0)
            
            # Pad to embedding dimension
            features = np.array(features[:self.embedding_dim])
            if len(features) < self.embedding_dim:
                padding = np.zeros(self.embedding_dim - len(features))
                features = np.concatenate([features, padding])
            
            node_features[node_id] = features.astype(np.float32)
        
        return node_features
    
    def extract_edge_features(self, graph: nx.DiGraph) -> Dict[Tuple, np.ndarray]:
        """
        Extract feature vectors for each edge
        
        Returns:
            Dictionary mapping (source, target) to feature vector
        """
        edge_features = {}
        edge_types = ['AST_CHILD', 'CONTROL_FLOW', 'CONTROL_DEPENDENCE', 'DATA_FLOW']
        edge_type_to_idx = {et: i for i, et in enumerate(edge_types)}
        
        for src, dst, attrs in graph.edges(data=True):
            features = np.zeros(len(edge_types) + 3)  # 4 types + 3 additional
            
            # One-hot encode edge type
            edge_type = attrs.get('type', 'AST_CHILD')
            if edge_type in edge_type_to_idx:
                features[edge_type_to_idx[edge_type]] = 1
            
            # Edge features
            features[-3] = 1.0 if attrs.get('variable') else 0.0  # Has variable
            features[-2] = 1.0 if attrs.get('is_backward', False) else 0.0
            features[-1] = 1.0  # Edge exists
            
            edge_features[(src, dst)] = features.astype(np.float32)
        
        return edge_features
    
    def generate_graph_embedding(self, graph: nx.DiGraph, 
                                method: str = 'mean') -> np.ndarray:
        """
        Generate a graph-level embedding
        
        Args:
            graph: The input graph
            method: Aggregation method ('mean', 'sum', 'max')
            
        Returns:
            Graph embedding vector
        """
        node_features = self.extract_node_features(graph)
        
        if not node_features:
            return np.zeros(self.embedding_dim, dtype=np.float32)
        
        feature_matrix = np.stack(list(node_features.values()))
        
        if method == 'mean':
            graph_embedding = np.mean(feature_matrix, axis=0)
        elif method == 'sum':
            graph_embedding = np.sum(feature_matrix, axis=0)
        elif method == 'max':
            graph_embedding = np.max(feature_matrix, axis=0)
        else:
            graph_embedding = np.mean(feature_matrix, axis=0)
        
        return graph_embedding.astype(np.float32)
    
    def extract_all_features(self, graph: nx.DiGraph) -> Dict[str, Any]:
        """Extract all features from a graph"""
        return {
            'node_features': self.extract_node_features(graph),
            'edge_features': self.extract_edge_features(graph),
            'graph_embedding': self.generate_graph_embedding(graph),
            'statistics': {
                'num_nodes': graph.number_of_nodes(),
                'num_edges': graph.number_of_edges(),
                'density': nx.density(graph),
            }
        }