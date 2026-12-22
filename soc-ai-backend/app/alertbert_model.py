from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Iterable

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.cluster import AgglomerativeClustering

PAD_TOKEN = "<PAD>"
MASK_TOKEN = "<MASK>"
UNK_TOKEN = "<UNK>"
BASE_TOKENS = [PAD_TOKEN, MASK_TOKEN, UNK_TOKEN]


def hash_host_bucket(host: str, max_buckets: int = 64) -> int:
    """Hashes host name into [1, max_buckets-1]; bucket 0 is reserved for dropped/unknown host."""
    if not host:
        return 0
    h = int(hashlib.blake2b(host.lower().encode("utf-8"), digest_size=4).hexdigest(), 16)
    return 1 + (h % (max_buckets - 1))


class AlertVocabulary:
    def __init__(self, min_freq: int = 10) -> None:
        self.min_freq = min_freq
        self.counter: Counter[str] = Counter()
        self.itos: list[str] = list(BASE_TOKENS)
        self.stoi: dict[str, int] = {t: i for i, t in enumerate(self.itos)}

    def fit(self, tokens: Iterable[str]) -> None:
        self.counter.update(tokens)
        kept = sorted(
            [tok for tok, cnt in self.counter.items() if cnt >= self.min_freq and tok not in BASE_TOKENS]
        )
        self.itos = list(BASE_TOKENS) + kept
        self.stoi = {t: i for i, t in enumerate(self.itos)}

    def encode(self, token: str) -> int:
        return self.stoi.get(token, self.stoi[UNK_TOKEN])

    def get_class_weights(self, temperature: float = 0.5) -> torch.Tensor:
        """Inverse frequency class weights (mild temperature to avoid exploding rare classes)."""
        counts = np.ones(len(self.itos), dtype=np.float32)
        for idx, tok in enumerate(self.itos):
            if idx < len(BASE_TOKENS):
                counts[idx] = 0.0
            else:
                counts[idx] = float(max(1, self.counter.get(tok, 1)))
        valid = counts > 0
        weights = np.zeros_like(counts)
        if np.any(valid):
            inv = np.power(counts[valid], -temperature)
            inv = inv / np.mean(inv)
            inv = np.clip(inv, 0.25, 6.0)
            weights[valid] = inv
        # Give <UNK> small non-zero weight so it is ignored during primary loss
        weights[self.stoi[UNK_TOKEN]] = 0.1
        return torch.tensor(weights, dtype=torch.float32)

    def save(self, path: str | Path) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "min_freq": self.min_freq,
            "itos": self.itos,
            "counts": {k: int(v) for k, v in self.counter.items() if k in self.stoi},
        }
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> AlertVocabulary:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        vocab = cls(min_freq=int(data.get("min_freq", 10)))
        vocab.itos = list(data["itos"])
        vocab.stoi = {t: i for i, t in enumerate(vocab.itos)}
        vocab.counter = Counter(data.get("counts", {}))
        return vocab

    def __len__(self) -> int:
        return len(self.itos)


class RotaryTimeEncoding(nn.Module):
    """
    Rotary Position/Time Encoding (RoPE) over relative timestamps (seconds).
    Ensures self-attention depends ONLY on delta-t = t_j - t_i (zero absolute time leakage).
    """

    def __init__(self, head_dim: int, max_exp: int = 14, cutoff: float = 0.75) -> None:
        super().__init__()
        assert head_dim % 2 == 0, "head_dim must be even for RoPE"
        self.head_dim = head_dim
        half = head_dim // 2
        n_rot = max(1, int(half * cutoff))
        exps = torch.linspace(0, max_exp, steps=n_rot)
        freqs = 1.0 / (2.0 ** exps)
        if n_rot < half:
            freqs = torch.cat([freqs, torch.zeros(half - n_rot)], dim=0)
        self.register_buffer("inv_freq", freqs, persistent=False)

    def apply(self, q: torch.Tensor, k: torch.Tensor, rel_time: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        # q, k: [B, H, L, D]; rel_time: [B, L]
        angles = rel_time.unsqueeze(-1) * self.inv_freq.view(1, 1, -1)  # [B, L, D/2]
        cos = torch.cos(angles).unsqueeze(1)  # [B, 1, L, D/2]
        sin = torch.sin(angles).unsqueeze(1)

        def _rot(x: torch.Tensor) -> torch.Tensor:
            x1 = x[..., ::2]
            x2 = x[..., 1::2]
            rx1 = x1 * cos - x2 * sin
            rx2 = x1 * sin + x2 * cos
            return torch.stack([rx1, rx2], dim=-1).flatten(-2)

        return _rot(q), _rot(k)


class RoPEEncoderBlock(nn.Module):
    def __init__(
        self,
        d_model: int,
        n_heads: int,
        ff_mult: int = 4,
        dropout: float = 0.1,
        max_exp: int = 14,
        use_rope: bool = True,
    ) -> None:
        super().__init__()
        assert d_model % n_heads == 0
        self.n_heads = n_heads
        self.head_dim = d_model // n_heads
        self.use_rope = use_rope
        self.norm1 = nn.LayerNorm(d_model)
        self.qkv = nn.Linear(d_model, d_model * 3, bias=False)
        self.proj = nn.Linear(d_model, d_model, bias=False)
        self.rope = RotaryTimeEncoding(self.head_dim, max_exp=max_exp)
        self.attn_drop = nn.Dropout(dropout)

        self.norm2 = nn.LayerNorm(d_model)
        ff_dim = d_model * ff_mult
        self.ff = nn.Sequential(
            nn.Linear(d_model, ff_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(ff_dim, d_model),
            nn.Dropout(dropout),
        )

    def forward(self, x: torch.Tensor, rel_time: torch.Tensor, pad_mask: torch.Tensor) -> torch.Tensor:
        bsz, seqlen, dim = x.shape
        h = self.norm1(x)
        qkv = self.qkv(h).view(bsz, seqlen, 3, self.n_heads, self.head_dim).permute(2, 0, 3, 1, 4)
        q, k, v = qkv[0], qkv[1], qkv[2]
        if self.use_rope:
            q, k = self.rope.apply(q, k, rel_time)

        scores = torch.matmul(q, k.transpose(-2, -1)) / math.sqrt(self.head_dim)
        # pad_mask: True where token is PAD
        key_mask = pad_mask.unsqueeze(1).unsqueeze(2)  # [B, 1, 1, L]
        scores = scores.masked_fill(key_mask, -1e4)
        attn = F.softmax(scores, dim=-1)
        attn = self.attn_drop(attn)
        out = torch.matmul(attn, v).transpose(1, 2).contiguous().view(bsz, seqlen, dim)
        x = x + self.proj(out)
        x = x + self.ff(self.norm2(x))
        return x


class AlertBERTModel(nn.Module):
    """Lightweight self-supervised AlertBERT model (RoPE time encoding + MLM head)."""

    def __init__(
        self,
        vocab_size: int,
        d_model: int = 32,
        n_heads: int = 2,
        num_layers: int = 2,
        ff_mult: int = 4,
        max_host_buckets: int = 64,
        dropout: float = 0.1,
        use_rope: bool = True,
    ) -> None:
        super().__init__()
        self.vocab_size = vocab_size
        self.d_model = d_model
        self.n_heads = n_heads
        self.num_layers = num_layers
        self.ff_mult = ff_mult
        self.max_host_buckets = max_host_buckets
        self.use_rope = use_rope

        self.token_emb = nn.Embedding(vocab_size, d_model, padding_idx=0)
        self.host_emb = nn.Embedding(max_host_buckets, d_model, padding_idx=0)
        self.emb_norm = nn.LayerNorm(d_model)
        self.blocks = nn.ModuleList(
            [
                RoPEEncoderBlock(
                    d_model=d_model,
                    n_heads=n_heads,
                    ff_mult=ff_mult,
                    dropout=dropout,
                    use_rope=use_rope,
                )
                for _ in range(num_layers)
            ]
        )
        self.final_norm = nn.LayerNorm(d_model)
        self.mlm_bias = nn.Parameter(torch.zeros(vocab_size))
        self.init_weights()

    def init_weights(self) -> None:
        std = 1.0 / math.sqrt(self.d_model)
        nn.init.normal_(self.token_emb.weight, mean=0.0, std=std)
        with torch.no_grad():
            self.token_emb.weight[0].zero_()
        nn.init.normal_(self.host_emb.weight, mean=0.0, std=std * 0.5)
        with torch.no_grad():
            self.host_emb.weight[0].zero_()

    def _hidden(
        self,
        token_ids: torch.Tensor,
        rel_time: torch.Tensor,
        host_ids: torch.Tensor | None = None,
    ) -> torch.Tensor:
        pad_mask = token_ids == 0
        x = self.token_emb(token_ids)
        if host_ids is not None:
            x = x + 0.35 * self.host_emb(host_ids)
        x = self.emb_norm(x)
        for blk in self.blocks:
            x = blk(x, rel_time, pad_mask)
        return self.final_norm(x)

    def forward(
        self,
        token_ids: torch.Tensor,
        rel_time: torch.Tensor,
        host_ids: torch.Tensor | None = None,
    ) -> torch.Tensor:
        h = self._hidden(token_ids, rel_time, host_ids)
        # Weight-tied MLM projection
        return F.linear(h, self.token_emb.weight, self.mlm_bias)

    @torch.no_grad()
    def encode(
        self,
        token_ids: torch.Tensor,
        rel_time: torch.Tensor,
        host_ids: torch.Tensor | None = None,
    ) -> np.ndarray:
        """Returns L2-normalized contextual embeddings [L, D] for a single alert sequence."""
        self.eval()
        h = self._hidden(token_ids, rel_time, host_ids)
        h = F.normalize(h, p=2, dim=-1)
        return h.squeeze(0).cpu().numpy()

    def config_dict(self) -> dict[str, int | bool]:
        return {
            "vocab_size": self.vocab_size,
            "d_model": self.d_model,
            "n_heads": self.n_heads,
            "num_layers": self.num_layers,
            "ff_mult": self.ff_mult,
            "max_host_buckets": self.max_host_buckets,
            "use_rope": self.use_rope,
        }


def compute_alertbert_distance_matrix(
    embeddings: np.ndarray,
    timestamps: np.ndarray,
    hosts: list[str],
    w_emb: float = 0.72,
    w_time: float = 0.16,
    w_host: float = 0.12,
    max_time_gap_sec: float = 1800.0,
) -> np.ndarray:
    """Computes symmetric pairwise distance matrix in [0, 1] combining embedding, time, and host."""
    n = len(embeddings)
    if n <= 1:
        return np.zeros((n, n), dtype=np.float32)

    # Cosine distance mapped to [0, 1]
    cos_sim = np.clip(embeddings @ embeddings.T, -1.0, 1.0)
    d_emb = 0.5 * (1.0 - cos_sim)

    # Soft normalized time gap in [0, 1]
    dt = np.abs(timestamps[:, None] - timestamps[None, :])
    d_time = np.minimum(1.0, dt / max(1.0, max_time_gap_sec))

    # Host mismatch indicator
    host_arr = np.asarray(hosts)
    d_host = (host_arr[:, None] != host_arr[None, :]).astype(np.float32)

    dist = w_emb * d_emb + w_time * d_time + w_host * d_host
    dist = 0.5 * (dist + dist.T)
    np.fill_diagonal(dist, 0.0)
    return dist.astype(np.float32)


def cluster_alert_embeddings(
    embeddings: np.ndarray,
    timestamps: np.ndarray,
    hosts: list[str],
    distance_threshold: float = 0.34,
    w_emb: float = 0.72,
    w_time: float = 0.16,
    w_host: float = 0.12,
    max_time_gap_sec: float = 1800.0,
) -> np.ndarray:
    """Agglomerative clustering over AlertBERT contextual distance matrix."""
    n = len(embeddings)
    if n == 0:
        return np.array([], dtype=np.int32)
    if n == 1:
        return np.array([0], dtype=np.int32)

    dist = compute_alertbert_distance_matrix(
        embeddings=embeddings,
        timestamps=timestamps,
        hosts=hosts,
        w_emb=w_emb,
        w_time=w_time,
        w_host=w_host,
        max_time_gap_sec=max_time_gap_sec,
    )
    clustering = AgglomerativeClustering(
        n_clusters=None,
        metric="precomputed",
        linkage="average",
        distance_threshold=distance_threshold,
    )
    return clustering.fit_predict(dist).astype(np.int32)


def cluster_time_delta_baseline(
    timestamps: np.ndarray,
    delta_threshold_sec: float = 60.0,
) -> np.ndarray:
    """Traditional time-delta baseline grouping (no semantic embeddings)."""
    n = len(timestamps)
    if n == 0:
        return np.array([], dtype=np.int32)
    order = np.argsort(timestamps)
    labels = np.zeros(n, dtype=np.int32)
    cid = 0
    for i in range(1, n):
        if timestamps[order[i]] - timestamps[order[i - 1]] > delta_threshold_sec:
            cid += 1
        labels[order[i]] = cid
    return labels


def save_alertbert_checkpoint(
    model: AlertBERTModel,
    vocab: AlertVocabulary,
    model_dir: str | Path,
    clustering_params: dict[str, float],
) -> None:
    out = Path(model_dir)
    out.mkdir(parents=True, exist_ok=True)
    vocab.save(out / "alertbert_vocab.json")
    torch.save(
        {
            "config": model.config_dict(),
            "state_dict": model.state_dict(),
            "clustering": clustering_params,
        },
        out / "alertbert_model.pt",
    )


def load_alertbert_checkpoint(
    model_dir: str | Path,
) -> tuple[AlertBERTModel, AlertVocabulary, dict[str, float]]:
    base = Path(model_dir)
    vocab = AlertVocabulary.load(base / "alertbert_vocab.json")
    ckpt = torch.load(base / "alertbert_model.pt", map_location="cpu", weights_only=True)
    cfg = ckpt["config"]
    model = AlertBERTModel(
        vocab_size=int(cfg["vocab_size"]),
        d_model=int(cfg["d_model"]),
        n_heads=int(cfg["n_heads"]),
        num_layers=int(cfg["num_layers"]),
        ff_mult=int(cfg["ff_mult"]),
        max_host_buckets=int(cfg["max_host_buckets"]),
        dropout=0.0,
        use_rope=bool(cfg.get("use_rope", True)),
    )
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    clustering_params = dict(ckpt.get("clustering", {}))
    return model, vocab, clustering_params
