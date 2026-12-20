"""
Graph Transformer Model for Vulnerability Detection
"""
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv, GATConv, TransformerConv, global_mean_pool
from torch_geometric.data import Data, Batch

class GraphTransformerLayer(nn.Module):
    """Single Graph Transformer Layer with Multi-Head Attention"""
    
    def __init__(self, in_channels, out_channels, heads=4, dropout=0.1):
        super().__init__()
        self.attention = TransformerConv(
            in_channels, 
            out_channels // heads, 
            heads=heads,
            dropout=dropout,
            edge_dim=None
        )
        self.norm = nn.LayerNorm(out_channels)
        self.ffn = nn.Sequential(
            nn.Linear(out_channels, out_channels * 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(out_channels * 2, out_channels)
        )
        self.dropout = nn.Dropout(dropout)
        
    def forward(self, x, edge_index):
        # Multi-Head Graph Attention
        attn_out = self.attention(x, edge_index)
        attn_out = self.dropout(attn_out)
        x = self.norm(x + attn_out)  # Residual connection
        
        # Feed-Forward Network
        ffn_out = self.ffn(x)
        ffn_out = self.dropout(ffn_out)
        x = self.norm(x + ffn_out)  # Residual connection
        
        return x

class VulnerabilityGraphTransformer(nn.Module):
    """
    Graph Transformer for Vulnerability Detection
    
    Architecture:
    - Input: Node features (256-dim from Module 1)
    - 3x Graph Transformer Layers
    - Node Classification Head
    - Graph Classification Head
    - Attention Weights Extractor
    """
    
    def __init__(self, 
                 input_dim=256, 
                 hidden_dim=128, 
                 num_layers=3, 
                 num_heads=4,
                 num_classes=2,  # Safe(0) / Vulnerable(1)
                 num_vuln_types=5,  # Buffer Overflow, Use-After-Free, etc.
                 dropout=0.2):
        super().__init__()
        
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        
        # Input projection
        self.input_proj = nn.Linear(input_dim, hidden_dim)
        
        # Graph Transformer layers
        self.transformer_layers = nn.ModuleList([
            GraphTransformerLayer(
                hidden_dim if i > 0 else hidden_dim,
                hidden_dim,
                heads=num_heads,
                dropout=dropout
            )
            for i in range(num_layers)
        ])
        
        # Node-level classification (is this node vulnerable?)
        self.node_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, num_classes)  # [Safe, Vulnerable]
        )
        
        # Vulnerability type classifier
        self.type_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, num_vuln_types)
        )
        
        # Graph-level classification
        self.graph_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, 1)  # Binary: has vulnerability?
        )
        
        # Attention weights for explainability
        self.attention_weights = None
    
    def forward(self, data):
        """
        Forward pass
        
        Args:
            data: PyG Data object with x (node features), edge_index, batch
            
        Returns:
            node_pred: Per-node vulnerability scores
            graph_pred: Graph-level vulnerability score
            attn_weights: Attention weights for heatmap
        """
        x, edge_index, batch = data.x, data.edge_index, data.batch
        
        # Input projection
        x = self.input_proj(x)
        x = F.relu(x)
        
        # Store attention weights from each layer
        attention_maps = []
        
        # Pass through transformer layers
        for layer in self.transformer_layers:
            x = layer(x, edge_index)
            # Store node embeddings for attention analysis
            attention_maps.append(x.clone())
        
        # Node-level predictions
        node_logits = self.node_classifier(x)
        node_probs = F.softmax(node_logits, dim=-1)
        
        # Vulnerability type predictions
        type_logits = self.type_classifier(x)
        type_probs = F.softmax(type_logits, dim=-1)
        
        # Graph-level prediction (mean pooling)
        graph_emb = global_mean_pool(x, batch)
        graph_logits = self.graph_classifier(graph_emb)
        graph_prob = torch.sigmoid(graph_logits)
        
        # Store attention for explainability
        self.attention_weights = attention_maps[-1]  # Last layer attention
        
        return {
            'node_scores': node_probs,       # [num_nodes, 2]
            'vuln_types': type_probs,        # [num_nodes, 5]
            'graph_score': graph_prob,       # [batch_size, 1]
            'node_embeddings': x,            # [num_nodes, hidden_dim]
            'attention_weights': self.attention_weights  # For heatmap
        }

class VulnerabilityDetector:
    """Wrapper class for vulnerability detection inference"""
    
    def __init__(self, model_path=None):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model = VulnerabilityGraphTransformer()
        self.model.to(self.device)
        self.model.eval()
        
        if model_path and torch.cuda.is_available() == False:
            try:
                self.model.load_state_dict(
                    torch.load(model_path, map_location=self.device)
                )
                print(f"[Module2] Model loaded from {model_path}")
            except:
                print("[Module2] Using untrained model (will use heuristics)")
        
        self.vuln_types = [
            'Buffer Overflow',
            'Use-After-Free',
            'Format String',
            'Integer Overflow',
            'Null Pointer Dereference'
        ]
    
    def detect(self, graph_data, node_features, edge_index, node_lines=None):
        """
        Detect vulnerabilities in code graph
        
        Args:
            graph_data: NetworkX graph
            node_features: Dict of node features
            edge_index: Edge list
            node_lines: Optional line number mapping
            
        Returns:
            List of detected vulnerabilities
        """
        # Convert to PyG format
        try:
            # Prepare tensors
            num_nodes = len(node_features)
            x = torch.zeros(num_nodes, 256)
            
            for node_id, features in node_features.items():
                if node_id < num_nodes:
                    x[node_id] = torch.tensor(features)
            
            edge_index_tensor = torch.tensor(edge_index, dtype=torch.long).t().contiguous()
            
            # Create PyG Data object
            data = Data(x=x, edge_index=edge_index_tensor)
            data.batch = torch.zeros(num_nodes, dtype=torch.long)
            
            # Run detection
            with torch.no_grad():
                results = self.model(data)
            
            # Process results
            node_scores = results['node_scores']
            vuln_types = results['vuln_types']
            
            vulnerabilities = []
            
            for i in range(num_nodes):
                safe_score = node_scores[i][0].item()
                vuln_score = node_scores[i][1].item()
                
                # Get vulnerability type
                type_idx = torch.argmax(vuln_types[i]).item()
                type_confidence = vuln_types[i][type_idx].item()
                
                # Only report if vulnerability score > threshold
                if vuln_score > 0.3:  # Low threshold for demo
                    vuln_info = {
                        'node_id': i,
                        'vulnerability_score': round(vuln_score, 3),
                        'safe_score': round(safe_score, 3),
                        'vulnerability_type': self.vuln_types[type_idx],
                        'type_confidence': round(type_confidence, 3),
                        'is_vulnerable': vuln_score > 0.5
                    }
                    
                    if node_lines and i in node_lines:
                        vuln_info['line'] = node_lines[i]
                    
                    vulnerabilities.append(vuln_info)
            
            # Sort by vulnerability score
            vulnerabilities.sort(key=lambda x: x['vulnerability_score'], reverse=True)
            
            return vulnerabilities
            
        except Exception as e:
            print(f"[Module2] Detection error: {e}")
            # Fallback: Return heuristic-based detection
            return self._heuristic_detection(graph_data, node_lines)
    
    def _heuristic_detection(self, graph_data, node_lines=None):
        """
        Heuristic fallback detection when model unavailable
        Detects based on dangerous function calls and patterns
        """
        vulnerabilities = []
        
        dangerous_functions = {
            'strcpy': ('Buffer Overflow', 0.95),
            'strcat': ('Buffer Overflow', 0.90),
            'gets': ('Buffer Overflow', 0.98),
            'sprintf': ('Format String', 0.85),
            'scanf': ('Format String', 0.75),
            'malloc': ('Use-After-Free', 0.60),
            'free': ('Use-After-Free', 0.60),
            'memcpy': ('Buffer Overflow', 0.85),
            'system': ('Command Injection', 0.80),
        }
        
        for node_id, attrs in graph_data.nodes(data=True):
            node_name = attrs.get('name', '').lower()
            node_type = attrs.get('type', '')
            
            if node_type == 'CALL_EXPR':
                for func, (vuln_type, score) in dangerous_functions.items():
                    if func in node_name:
                        vuln_info = {
                            'node_id': node_id,
                            'vulnerability_score': score,
                            'safe_score': 1.0 - score,
                            'vulnerability_type': vuln_type,
                            'type_confidence': score,
                            'is_vulnerable': True,
                            'detection_method': 'heuristic'
                        }
                        
                        if node_lines and node_id in node_lines:
                            vuln_info['line'] = node_lines[node_id]
                        
                        vulnerabilities.append(vuln_info)
        
        vulnerabilities.sort(key=lambda x: x['vulnerability_score'], reverse=True)
        return vulnerabilities
    
    def generate_attention_heatmap(self, graph_data, node_features, edge_index):
        """
        Generate attention weights for code visualization
        """
        try:
            num_nodes = len(node_features)
            x = torch.zeros(num_nodes, 256)
            
            for node_id, features in node_features.items():
                if node_id < num_nodes:
                    x[node_id] = torch.tensor(features)
            
            edge_index_tensor = torch.tensor(edge_index, dtype=torch.long).t().contiguous()
            data = Data(x=x, edge_index=edge_index_tensor)
            data.batch = torch.zeros(num_nodes, dtype=torch.long)
            
            with torch.no_grad():
                results = self.model(data)
            
            attention = results['attention_weights']
            
            # Calculate node importance
            node_importance = attention.norm(dim=1).cpu().numpy()
            
            # Normalize to 0-1 range
            if node_importance.max() > node_importance.min():
                node_importance = (node_importance - node_importance.min()) / \
                                 (node_importance.max() - node_importance.min())
            
            return node_importance.tolist()
            
        except Exception as e:
            print(f"[Module2] Heatmap error: {e}")
            return []