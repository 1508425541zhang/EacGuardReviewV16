import torch
from torch import nn
from loop_model import LoopGuard


class Curriculum(nn.Module):
    def __init__(self, path):
        super().__init__()
        # Meta construction and assignment avoid allocating a second copy of the base.
        with torch.device('meta'):
            self.base = LoopGuard()
        checkpoint = torch.load(path, map_location='cpu', weights_only=True, mmap=True)
        state = checkpoint.get('state_dict', checkpoint.get('model', checkpoint))
        self.base.load_state_dict(state, assign=True)
        self.base.requires_grad_(False)
        self.base.blocks[-1].requires_grad_(True)
        self.base.final_norm.requires_grad_(True)
        self.base.classifier.requires_grad_(True)
        self.aux = nn.Linear(self.base.classifier.in_features, 10)
        nn.init.normal_(self.aux.weight, std=0.002)
        nn.init.zeros_(self.aux.bias)

    @torch.no_grad()
    def cache(self, x, mask):
        mask = mask.bool()
        if x.ndim != 3 or mask.shape != x.shape[:2] or x.shape[1] > self.base.max_length or not torch.all(mask.any(dim=1)):
            raise ValueError('invalid input or mask')
        hidden = self.base.input_proj(x) + self.base.position[:, :x.shape[1]]
        for block in self.base.blocks[:-1]:
            hidden = block(hidden, mask)
        return hidden

    def refine(self, hidden, mask, loops=2):
        if not 1 <= loops <= 4:
            raise ValueError('loops must be between 1 and 4')
        mask = mask.bool()
        if hidden.ndim != 3 or mask.shape != hidden.shape[:2] or not torch.all(mask.any(dim=1)):
            raise ValueError('invalid hidden state or mask')
        positions = torch.arange(mask.shape[1], device=mask.device).expand_as(mask)
        last = positions.masked_fill(~mask, -1).max(dim=1).values
        batch = torch.arange(hidden.shape[0], device=hidden.device)
        outputs = []
        for _ in range(loops):
            hidden = self.base.blocks[-1](hidden, mask)
            final = self.base.final_norm(hidden[batch, last])
            outputs.append(torch.cat((self.base.classifier(final), self.aux(final)), dim=-1).float())
        return torch.stack(outputs, dim=1)

    def forward(self, x, mask, loops=2):
        return self.refine(self.cache(x, mask), mask, loops)

    def save_delta(self, path):
        names = {name for name, parameter in self.named_parameters() if parameter.requires_grad}
        torch.save({name: value.detach().cpu() for name, value in self.named_parameters() if name in names}, path)

    def load_delta(self, path):
        delta = torch.load(path, map_location='cpu', weights_only=True)
        expected = {name: parameter for name, parameter in self.named_parameters() if parameter.requires_grad}
        if delta.keys() != expected.keys():
            raise ValueError('delta parameter names do not match')
        with torch.no_grad():
            for name, parameter in expected.items():
                if delta[name].shape != parameter.shape:
                    raise ValueError(f'delta shape mismatch: {name}')
                parameter.copy_(delta[name])
