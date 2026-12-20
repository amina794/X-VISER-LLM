"""
Advanced Graph Transformer with:
- Global + Local Attention (GraphGPS Hybrid)
- GraphCodeBERT Initial Embeddings
- Positional Encodings
- Focal Loss Training
- Attention Weights Extraction for Heatmaps
"""
import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np
from torch_geometric.nn import GCNConv, TransformerConv, global_mean_pool
import math

class PositionalEncoding(nn.Module):
    """Laplacian Positional Encoding for graph nodes"""
    
    def __init__(self, d_model, max_len=5000):
        super().__init__()
        pe = torch.zeros(max_len, d_model)
        position = torch.arange(0, max_len, dtype=torch.float).unsqueeze(1)
        div_term = torch.exp(torch.arange(0, d_model, 2).float() * 
                           (-math.log(10000.0) / d_model))
        pe[:, 0::2] = torch.sin(position * div_term)
        pe[:, 1::2] = torch.cos(position * div_term)
        self.register_buffer('pe', pe)
        self.linear = nn.Linear(d_model, d_model)
    
    def forward(self, x, node_indices=None):
        if node_indices is None:
            node_indices = torch.arange(x.size(0), device=x.device)
        pos_enc = self.pe[node_indices % self.pe.size(0)]
        return self.linear(pos_enc)


class GlobalGraphAttention(nn.Module):
    """GLOBAL ATTENTION: Every node attends to every other node"""
    
    def __init__(self, dim, num_heads=4, dropout=0.1):
        super().__init__()
        self.num_heads = num_heads
        self.head_dim = dim // num_heads
        self.scale = self.head_dim ** -0.5
        
        self.qkv = nn.Linear(dim, dim * 3)
        self.out_proj = nn.Linear(dim, dim)
        self.dropout = nn.Dropout(dropout)
        
    def forward(self, x):
        B, N, C = x.shape if len(x.shape) == 3 else (1, x.shape[0], x.shape[-1])
        if len(x.shape) == 2:
            x = x.unsqueeze(0)
        
        B, N, C = x.shape
        
        # Generate Q, K, V
        qkv = self.qkv(x).reshape(B, N, 3, self.num_heads, self.head_dim)
        qkv = qkv.permute(2, 0, 3, 1, 4)
        q, k, v = qkv[0], qkv[1], qkv[2]
        
        # Global attention: ALL nodes attend to ALL nodes
        attn = (q @ k.transpose(-2, -1)) * self.scale
        attn_weights = F.softmax(attn, dim=-1)
        attn_weights = self.dropout(attn_weights)
        
        # Weighted sum
        out = (attn_weights @ v).transpose(1, 2).reshape(B, N, C)
        out = self.out_proj(out)
        
        if out.shape[0] == 1:
            out = out.squeeze(0)
        
        # Return attention weights for heatmap
        return out, attn_weights.mean(dim=1)  # Average over heads


class LocalGraphAttention(nn.Module):
    """LOCAL ATTENTION: Only connected nodes via PDG edges"""
    
    def __init__(self, in_dim, out_dim, heads=4, dropout=0.1, edge_dim=None):
        super().__init__()
        self.conv = TransformerConv(in_dim, out_dim // heads, heads=heads,
                                     edge_dim=edge_dim, dropout=dropout)
        
    def forward(self, x, edge_index, edge_attr=None):
        return self.conv(x, edge_index, edge_attr)


class GraphGPSLayer(nn.Module):
    """
    GraphGPS Hybrid Layer:
    Local Message Passing + Global Self-Attention
    """
    
    def __init__(self, dim, heads=4, dropout=0.1):
        super().__init__()
        
        # Local: Message passing along PDG edges
        self.local_attention = LocalGraphAttention(dim, dim, heads, dropout)
        
        # Global: Every node attends to every node
        self.global_attention = GlobalGraphAttention(dim, heads, dropout)
        
        # Mixing gate
        self.gate = nn.Sequential(
            nn.Linear(dim * 2, dim),
            nn.Sigmoid()
        )
        
        # FFN
        self.ffn = nn.Sequential(
            nn.Linear(dim, dim * 4),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(dim * 4, dim)
        )
        
        self.norm1 = nn.LayerNorm(dim)
        self.norm2 = nn.LayerNorm(dim)
        self.norm3 = nn.LayerNorm(dim)
        self.dropout = nn.Dropout(dropout)
        
    def forward(self, x, edge_index):
        # 1. Local Message Passing (PDG structure)
        x_local = self.local_attention(x, edge_index)
        x_local = self.dropout(x_local)
        
        # 2. Global Self-Attention (All nodes)
        x_global, attn_weights = self.global_attention(x)
        x_global = self.dropout(x_global)
        
        # 3. Gate: Mix local and global info
        gate_input = torch.cat([x_local, x_global], dim=-1)
        gate = self.gate(gate_input)
        x_hybrid = gate * x_local + (1 - gate) * x_global
        
        # 4. Residual + Norm
        x = self.norm1(x + x_hybrid)
        
        # 5. FFN
        ffn_out = self.ffn(x)
        ffn_out = self.dropout(ffn_out)
        x = self.norm2(x + ffn_out)
        
        return x, attn_weights


class VulnerabilityGraphTransformer(nn.Module):
    """
    Complete Graph Transformer with:
    ✅ GraphCodeBERT Initial Features
    ✅ Positional Encodings
    ✅ Local (PDG) + Global Attention (GraphGPS Hybrid)
    ✅ Attention Weights for Heatmaps
    ✅ Focal Loss for Imbalanced Data
    """
    
    def __init__(self,
                 input_dim=768,      # GraphCodeBERT embedding size
                 hidden_dim=256,
                 num_layers=4,
                 num_heads=8,
                 num_classes=2,      # Safe vs Vulnerable
                 num_vuln_types=6,   # Types of vulnerabilities
                 dropout=0.1):
        super().__init__()
        
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        
        # GraphCodeBERT projection
        self.codebert_proj = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.GELU()
        )
        
        # Positional Encoding
        self.pos_encoding = PositionalEncoding(hidden_dim)
        
        # GraphGPS Layers (Local + Global Attention)
        self.layers = nn.ModuleList([
            GraphGPSLayer(hidden_dim, num_heads, dropout)
            for _ in range(num_layers)
        ])
        
        # Node Classification Head
        self.node_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, num_classes)
        )
        
        # Vulnerability Type Classifier
        self.type_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, num_vuln_types)
        )
        
        # Graph-level classifier
        self.graph_classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim // 2, 1)
        )
        
        # Stored attention weights
        self.attention_weights = []
        self.vuln_types = [
            'Buffer Overflow',
            'Use-After-Free', 
            'Format String',
            'Integer Overflow',
            'Null Pointer Dereference',
            'Command Injection'
        ]
    
    def forward(self, data):
        x, edge_index, batch = data.x, data.edge_index, data.batch
        
        # Project GraphCodeBERT features
        if x.shape[-1] == self.input_dim:
            x = self.codebert_proj(x)
        elif x.shape[-1] != self.hidden_dim:
            x = nn.Linear(x.shape[-1], self.hidden_dim).to(x.device)(x)
        
        # Add positional encoding
        pos_enc = self.pos_encoding(x)
        x = x + pos_enc
        
        # Store attention from each layer
        all_attention = []
        
        # Pass through GraphGPS layers
        for layer in self.layers:
            x, attn = layer(x, edge_index)
            all_attention.append(attn)
        
        # Store for explainability
        self.attention_weights = all_attention
        
        # Node predictions
        node_logits = self.node_classifier(x)
        node_probs = F.softmax(node_logits, dim=-1)
        
        # Type predictions
        type_logits = self.type_classifier(x)
        
        # Graph prediction
        graph_emb = global_mean_pool(x, batch)
        graph_logit = self.graph_classifier(graph_emb)
        graph_prob = torch.sigmoid(graph_logit)
        
        return {
            'node_scores': node_probs,
            'vuln_types': type_logits,
            'graph_score': graph_prob,
            'attention_weights': all_attention[-1] if all_attention else None,
            'node_embeddings': x
        }


class FocalLoss(nn.Module):
    """
    Focal Loss for handling class imbalance
    Rare vulnerabilities get higher weight
    """
    
    def __init__(self, alpha=0.25, gamma=2.0):
        super().__init__()
        self.alpha = alpha
        self.gamma = gamma
    
    def forward(self, inputs, targets):
        ce_loss = F.cross_entropy(inputs, targets, reduction='none')
        pt = torch.exp(-ce_loss)
        focal_loss = self.alpha * (1 - pt) ** self.gamma * ce_loss
        return focal_loss.mean()