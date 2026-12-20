"""
Graph Normalization & Optimization Module (FE-4)
Normalizes and optimizes graph representations for Graph Transformer
"""

import networkx as nx
import numpy as np
from typing import Dict, List, Tuple, Optional
import copy

class GraphOptimizer:
    """Optimize and normalize code graphs for transformer processing"""
    
    def __init__(self, max_nodes: int = 1000, max_edges_per_node: int = 50):
        self.max_nodes = max_nodes
        self.max_edges_per_node = max_edges_per_node
        
    def normalize_graph(self, graph: nx.DiGraph) -> nx.DiGraph:
        """
        Apply normalization steps to graph
        
        Steps:
        1. Remove isolated nodes
        2. Normalize node IDs
        3. Add reverse edges for message passing
        4. Ensure graph is within size limits
        """
        graph = copy.deepcopy(graph)
        
        # Step 1: Remove isolated nodes (no edges)
        isolated_nodes = list(nx.isolates(graph))
        graph.remove_nodes_from(isolated_nodes)
        
        # Step 2: Remap node IDs to sequential integers
        mapping = {old_id: new_id for new_id, old_id in enumerate(graph.nodes())}
        graph = nx.relabel_nodes(graph, mapping)
        
        # Step 3: Add reverse edges for bidirectional message passing
        reverse_edges = []
        for src, dst, attrs in graph.edges(data=True):
            reverse_attrs = attrs.copy()
            reverse_attrs['type'] = f"REVERSE_{attrs.get('type', 'UNKNOWN')}"
            reverse_edges.append((dst, src, reverse_attrs))
        
        graph.add_edges_from(reverse_edges)
        
        # Step 4: Truncate if too large
        if graph.number_of_nodes() > self.max_nodes:
            graph = self._truncate_graph(graph)
        
        return graph
    
    def _truncate_graph(self, graph: nx.DiGraph) -> nx.DiGraph:
        """Truncate graph to max_nodes while preserving important nodes"""
        # Calculate node importance (degree + centrality)
        importance = {}
        degrees = dict(graph.degree())
        
        for node in graph.nodes():
            importance[node] = degrees[node]
        
        # Keep top max_nodes nodes
        top_nodes = sorted(importance, key=importance.get, reverse=True)[:self.max_nodes]
        
        # Create subgraph with top nodes
        subgraph = graph.subgraph(top_nodes).copy()
        
        return subgraph
    
    def prune_edges(self, graph: nx.DiGraph) -> nx.DiGraph:
        """Prune excessive edges per node"""
        graph = copy.deepcopy(graph)
        
        nodes_to_prune = []
        for node in graph.nodes():
            if graph.degree(node) > self.max_edges_per_node:
                nodes_to_prune.append(node)
        
        for node in nodes_to_prune:
            edges = list(graph.edges(node, data=True))
            # Sort edges by some metric (here we keep first max_edges_per_node)
            edges_to_remove = edges[self.max_edges_per_node:]
            graph.remove_edges_from([(e[0], e[1]) for e in edges_to_remove])
        
        return graph
    
    def add_positional_encoding(self, graph: nx.DiGraph) -> nx.DiGraph:
        """
        Add positional encoding to nodes based on graph structure
        Uses Laplacian eigenvectors for position encoding
        """
        graph = copy.deepcopy(graph)
        
        try:
            # Convert to undirected for Laplacian
            ug = graph.to_undirected()
            
            # Get Laplacian matrix
            L = nx.laplacian_matrix(ug).todense()
            
            # Compute eigenvectors
            eigenvals, eigenvects = np.linalg.eigh(L)
            
            # Use first k eigenvectors as positional encoding
            k = min(8, len(eigenvals))  # Use up to 8 dimensions
            
            for i, node in enumerate(sorted(graph.nodes())):
                pos_enc = eigenvects[i, :k].astype(np.float32)
                graph.nodes[node]['positional_encoding'] = pos_enc.tolist()
                
        except Exception as e:
            print(f"[GraphOptimizer] Could not compute positional encoding: {e}")
            # Fallback: use node degree as simple encoding
            for node in graph.nodes():
                degree = graph.degree(node)
                graph.nodes[node]['positional_encoding'] = [float(degree)]
                
        return graph
    
    def optimize_for_transformer(self, graph: nx.DiGraph) -> Tuple[nx.DiGraph, Dict]:
        """
        Complete optimization pipeline for Graph Transformer
        
        Returns:
            Tuple of (optimized_graph, optimization_stats)
        """
        original_stats = {
            'nodes': graph.number_of_nodes(),
            'edges': graph.number_of_edges(),
        }
        
        # Normalize
        graph = self.normalize_graph(graph)
        
        # Prune edges
        graph = self.prune_edges(graph)
        
        # Add positional encoding
        graph = self.add_positional_encoding(graph)
        
        optimized_stats = {
            'nodes': graph.number_of_nodes(),
            'edges': graph.number_of_edges(),
        }
        
        stats = {
            'original': original_stats,
            'optimized': optimized_stats,
            'reduction': {
                'nodes': original_stats['nodes'] - optimized_stats['nodes'],
                'edges': original_stats['edges'] - optimized_stats['edges'],
            }
        }
        
        return graph, stats
    
    def prepare_batch(self, graphs: List[nx.DiGraph]) -> Dict:
        """
        Prepare a batch of graphs for transformer processing
        
        Returns dictionary with:
        - node_features: List of node feature matrices
        - edge_index: List of edge indices
        - batch_info: Batch metadata
        """
        batch = {
            'graphs': [],
            'node_counts': [],
            'edge_counts': [],
            'total_nodes': 0,
            'total_edges': 0,
        }
        
        for graph in graphs:
            optimized, _ = self.optimize_for_transformer(graph)
            batch['graphs'].append(optimized)
            batch['node_counts'].append(optimized.number_of_nodes())
            batch['edge_counts'].append(optimized.number_of_edges())
            batch['total_nodes'] += optimized.number_of_nodes()
            batch['total_edges'] += optimized.number_of_edges()
        
        return batch