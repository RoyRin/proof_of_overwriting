"""
Proof-of-overwrite timing experiment.

Goal: Prove that a full region of memory was actually written and is readable,
not faked by an adversary using a small buffer + streaming hash.

Step 1 (FILL): Generate N bytes of chained hash data:
    mem[0] = hash(R[0] || seed)
    mem[i] = hash(R[i] || mem[i-1])
  This is sequential — you MUST store each block to compute the next.

Step 2 (VERIFY): Hash the entire buffer: hash(mem[0] || mem[1] || ... || mem[N])
  This requires reading back all N bytes. If an adversary didn't store them,
  they'd have to recompute the chain, roughly doubling the time.

We measure timings for both steps at various buffer sizes.
"""

import hashlib
import os
import time
import struct
import sys


def fill_buffer(size_bytes: int, seed: bytes) -> bytearray:
    """
    Fill a buffer with chained hashes.
    Each 32-byte block depends on a fresh random value and the previous block.
    """
    BLOCK = 32  # SHA-256 output size
    n_blocks = size_bytes // BLOCK
    buf = bytearray(size_bytes)

    # Use seed to init a deterministic PRNG stream (so experiment is reproducible)
    # We use os.urandom for R[i] to simulate true randomness; for reproducibility
    # you could swap to a seeded CSPRNG.
    rng_state = hashlib.sha256(seed).digest()

    # mem[0] = hash(R[0] || seed)
    r0 = hashlib.sha256(rng_state).digest()  # derive R[0] from rng_state
    block = hashlib.sha256(r0 + seed).digest()
    buf[0:BLOCK] = block

    for i in range(1, n_blocks):
        # Advance RNG: R[i] derived from rng_state chain
        rng_state = hashlib.sha256(rng_state + struct.pack("<Q", i)).digest()
        # mem[i] = hash(R[i] || mem[i-1])
        block = hashlib.sha256(rng_state + block).digest()
        buf[i * BLOCK : (i + 1) * BLOCK] = block

    return buf


def hash_buffer(buf: bytearray) -> bytes:
    """Hash the entire buffer in one pass."""
    return hashlib.sha256(buf).digest()


def run_experiment(size_mb: float, seed: bytes) -> dict:
    size_bytes = int(size_mb * 1024 * 1024)
    # Round down to multiple of 32
    size_bytes = (size_bytes // 32) * 32

    # Step 1: Fill
    t0 = time.perf_counter()
    buf = fill_buffer(size_bytes, seed)
    t_fill = time.perf_counter() - t0

    # Step 2: Hash entire buffer
    t0 = time.perf_counter()
    digest = hash_buffer(buf)
    t_hash = time.perf_counter() - t0

    return {
        "size_mb": size_mb,
        "size_bytes": size_bytes,
        "n_blocks": size_bytes // 32,
        "fill_time_s": t_fill,
        "hash_time_s": t_hash,
        "fill_rate_MBps": size_mb / t_fill if t_fill > 0 else float("inf"),
        "hash_rate_MBps": size_mb / t_hash if t_hash > 0 else float("inf"),
        "digest": digest.hex(),
    }


def main():
    sizes_mb = [1, 10, 50, 100, 200, 500]
    seed = os.urandom(32)

    print(f"Seed: {seed.hex()}")
    print(f"{'Size (MB)':>10} | {'Fill (s)':>10} | {'Hash (s)':>10} | "
          f"{'Fill MB/s':>10} | {'Hash MB/s':>10} | {'Ratio':>8}")
    print("-" * 75)

    results = []
    for size_mb in sizes_mb:
        r = run_experiment(size_mb, seed)
        results.append(r)
        ratio = r["fill_time_s"] / r["hash_time_s"] if r["hash_time_s"] > 0 else 0
        print(f"{r['size_mb']:>10.0f} | {r['fill_time_s']:>10.4f} | {r['hash_time_s']:>10.4f} | "
              f"{r['fill_rate_MBps']:>10.1f} | {r['hash_rate_MBps']:>10.1f} | {ratio:>8.2f}")

    print()
    print("Key insight: If an adversary only stored a small buffer and had to")
    print("recompute the chain during the HASH step, the hash time would be")
    print("roughly equal to fill time (ratio ≈ 1), not much faster.")
    print()
    print(f"Final 100MB digest: {results[3]['digest']}")


if __name__ == "__main__":
    main()
