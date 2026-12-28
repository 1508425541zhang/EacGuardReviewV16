import math
import torch
from torch import nn
from torch.nn import functional as F


class AttentionBlock(nn.Module):
    def __init__(self, d, heads, hidden, residual_scale):
        super().__init__()
        if d % heads:
            raise ValueError('d must be divisible by heads')
        self.heads = heads
        self.head_dim = d // heads
        self.residual_scale = residual_scale
        self.norm1 = nn.LayerNorm(d)
        self.qkv = nn.Linear(d, 3 * d)
        self.proj = nn.Linear(d, d)
        self.head_logits = nn.Parameter(torch.zeros(heads))
        self.norm2 = nn.LayerNorm(d)
        self.ff_in = nn.Linear(d, hidden)
        self.ff_out = nn.Linear(hidden, d)

    def forward(self, x, mask):
        batch, length, width = x.shape
        qkv = self.qkv(self.norm1(x)).reshape(batch, length, 3, self.heads, self.head_dim)
        q, k, v = qkv.permute(2, 0, 3, 1, 4).unbind(0)
        # SDPA boolean mask uses True for keys allowed to participate.
        attention = F.scaled_dot_product_attention(q, k, v, attn_mask=mask[:, None, None, :])
        coefficients = self.head_logits.softmax(dim=0) * self.heads
        attention = attention * coefficients[None, :, None, None]
        attention = attention.transpose(1, 2).reshape(batch, length, width)
        x = x + self.residual_scale * self.proj(attention)
        x = x + self.residual_scale * self.ff_out(F.gelu(self.ff_in(self.norm2(x))))
        return x


class LoopGuard(nn.Module):
    def __init__(self, din=75, d=1536, heads=12, depth=18, hidden=6528, max_length=8):
        super().__init__()
        if depth < 1 or max_length < 1:
            raise ValueError('depth and max_length must be positive')
        self.max_length = max_length
        self.input_proj = nn.Linear(din, d)
        self.position = nn.Parameter(torch.zeros(1, max_length, d))
        scale = 1.0 / math.sqrt(2 * (depth - 1 + 4))
        self.blocks = nn.ModuleList(AttentionBlock(d, heads, hidden, scale) for _ in range(depth))
        self.final_norm = nn.LayerNorm(d)
        self.classifier = nn.Linear(d, 1)
        self.apply(self._init_weights)
        nn.init.normal_(self.position, std=0.02)

    @staticmethod
    def _init_weights(module):
        if isinstance(module, nn.Linear):
            nn.init.normal_(module.weight, std=0.02)
            if module.bias is not None:
                nn.init.zeros_(module.bias)

    def forward(self, x, mask, loops=4):
        if x.ndim != 3 or mask.shape != x.shape[:2] or x.shape[1] > self.max_length:
            raise ValueError('invalid input or mask shape')
        if not 1 <= loops <= 4:
            raise ValueError('loops must be between 1 and 4')
        mask = mask.bool()
        if not torch.all(mask.any(dim=1)):
            raise ValueError('each sequence must contain a valid token')
        x = self.input_proj(x) + self.position[:, :x.shape[1]]
        for block in self.blocks[:-1]:
            x = block(x, mask)
        positions = torch.arange(mask.shape[1], device=mask.device).expand_as(mask)
        last = positions.masked_fill(~mask, -1).max(dim=1).values
        batch = torch.arange(x.shape[0], device=x.device)
        logits = []
        for _ in range(loops):
            x = self.blocks[-1](x, mask)
            logits.append(self.classifier(self.final_norm(x[batch, last])).squeeze(-1).float())
        return torch.stack(logits, dim=1)

    def heads_summary(self):
        return [(block.head_logits.detach().float().softmax(dim=0) * block.heads).cpu().tolist() for block in self.blocks]
