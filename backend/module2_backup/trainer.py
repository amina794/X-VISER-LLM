"""
Module 2 Training Script
Trains Graph Transformer on Juliet/Devign datasets
"""
import torch
import torch.nn as nn
from torch_geometric.data import Data, DataLoader
from torch_geometric.nn import global_mean_pool
import numpy as np
import json
import os
from pathlib import Path
from .models import VulnerabilityGraphTransformer

class GraphTransformerTrainer:
    """Trainer for Vulnerability Graph Transformer"""
    
    def __init__(self, model, device=None):
        self.model = model
        self.device = device or torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model.to(self.device)
        
        # Loss functions
        self.node_criterion = nn.CrossEntropyLoss()
        self.type_criterion = nn.CrossEntropyLoss()
        self.graph_criterion = nn.BCEWithLogitsLoss()
        
        self.optimizer = torch.optim.AdamW(
            model.parameters(), 
            lr=0.001, 
            weight_decay=1e-4
        )
        self.scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
            self.optimizer, T_max=50
        )
        
        self.train_history = []
    
    def create_dummy_data(self, num_samples=100):
        """
        Create synthetic training data
        In production, replace with real Juliet/Devign data
        """
        graphs = []
        labels = []
        
        for _ in range(num_samples):
            # Random graph size
            num_nodes = np.random.randint(10, 50)
            num_edges = np.random.randint(num_nodes, num_nodes * 3)
            
            # Random features
            x = torch.randn(num_nodes, 256)
            
            # Random edges (avoid self-loops)
            edge_index = torch.randint(0, num_nodes, (2, num_edges))
            edge_index = edge_index[:, edge_index[0] != edge_index[1]]
            
            # Labels: 30% vulnerable
            is_vulnerable = np.random.random() < 0.3
            
            if is_vulnerable:
                # Mark some nodes as vulnerable
                y_node = torch.zeros(num_nodes, dtype=torch.long)
                vuln_nodes = np.random.choice(num_nodes, size=max(1, num_nodes//5), replace=False)
                y_node[vuln_nodes] = 1
            else:
                y_node = torch.zeros(num_nodes, dtype=torch.long)
            
            data = Data(
                x=x, 
                edge_index=edge_index,
                y_node=y_node,
                y_graph=torch.tensor([float(is_vulnerable)])
            )
            
            graphs.append(data)
        
        return graphs
    
    def train_epoch(self, data_loader):
        """Train for one epoch"""
        self.model.train()
        total_loss = 0
        
        for batch in data_loader:
            batch = batch.to(self.device)
            
            # Forward pass
            outputs = self.model(batch)
            
            # Calculate losses
            node_loss = self.node_criterion(
                outputs['node_scores'], 
                batch.y_node
            )
            
            type_loss = self.type_criterion(
                outputs['vuln_types'],
                batch.y_node  # Simplified: node label as type
            )
            
            graph_loss = self.graph_criterion(
                outputs['graph_score'],
                batch.y_graph.view(-1, 1)
            )
            
            # Combined loss
            loss = node_loss + 0.5 * type_loss + 0.3 * graph_loss
            
            # Backpropagation
            self.optimizer.zero_grad()
            loss.backward()
            self.optimizer.step()
            
            total_loss += loss.item()
        
        return total_loss / len(data_loader)
    
    def train(self, epochs=30, batch_size=8):
        """Train the model"""
        print("[Module2] Training Graph Transformer...")
        
        # Create dummy data (replace with real dataset)
        train_data = self.create_dummy_data(100)
        
        data_loader = DataLoader(train_data, batch_size=batch_size, shuffle=True)
        
        for epoch in range(epochs):
            avg_loss = self.train_epoch(data_loader)
            self.scheduler.step()
            
            self.train_history.append({
                'epoch': epoch + 1,
                'loss': avg_loss
            })
            
            if (epoch + 1) % 5 == 0:
                print(f"  Epoch {epoch+1}/{epochs} - Loss: {avg_loss:.4f}")
        
        print(f"[Module2] Training complete! Final loss: {self.train_history[-1]['loss']:.4f}")
        return self.train_history
    
    def save_model(self, path):
        """Save trained model"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        torch.save(self.model.state_dict(), path)
        print(f"[Module2] Model saved to {path}")

# Quick training function
def train_if_needed(model_path):
    """Train model if not already trained"""
    if os.path.exists(model_path):
        print(f"[Module2] Model exists: {model_path}")
        return True
    
    print("[Module2] No trained model found. Training new model...")
    model = VulnerabilityGraphTransformer()
    trainer = GraphTransformerTrainer(model)
    trainer.train(epochs=20)
    trainer.save_model(model_path)
    return True