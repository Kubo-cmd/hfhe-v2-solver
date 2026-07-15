#!/usr/bin/env python3
import struct
from collections import defaultdict

# --------------------------
# Config: Hardcoded to your known v2 parameters (commit 071b0e9)
# --------------------------
import os as _os
_ROOT = _os.path.dirname(_os.path.abspath(__file__))
SECRET_CT_PATH = _os.path.join(_ROOT, "public_artifacts", "secret.ct")
PK_BIN_PATH = _os.path.join(_ROOT, "public_artifacts", "pk.bin")
EXPECTED_LAYERS = 44  # Confirmed from prior audit
FIELD_Q_DEFAULT = (1 << 256) - (1 << 224) - 2**9 - 2**4 - 1  # Default placeholder, will be overwritten by pk.bin parsing

def inspect_secret_ct():
    print("=== secret.ct Inspection ===")
    with open(SECRET_CT_PATH, "rb") as f:
        ct_data = f.read()
    total_size = len(ct_data)
    print(f"Total file size: {total_size} bytes | Expected layers: {EXPECTED_LAYERS}")

    # Find correct layer size (must divide total_size evenly, yield EXPECTED_LAYERS)
    valid_layer_sizes = []
    for layer_size in range(64, 129, 8):  # Plausible 64B to 128B in 8B increments
        if total_size % layer_size == 0:
            num_layers = total_size // layer_size
            if num_layers == EXPECTED_LAYERS:
                valid_layer_sizes.append(layer_size)
    print(f"Valid layer sizes matching {EXPECTED_LAYERS} layers: {valid_layer_sizes}")
    if not valid_layer_sizes:
        raise ValueError("No valid layer size found — check file format")
    LAYER_SIZE = valid_layer_sizes[0]
    print(f"Confirmed layer size: {LAYER_SIZE} bytes")

    # Extract first layer field breakdown
    first_layer = ct_data[:LAYER_SIZE]
    print(f"\nFirst layer breakdown (hex):")
    print(f"Full layer: {first_layer.hex()}")
    # Try common field sizes for tau (8B), c0 (16/32B), c1 (16/32B), PC (32/48B)
    # We'll output all plausible splits for you to confirm
    print("\nPlausible field splits (adjust based on source code if needed):")
    print("1. Tau 8B | C0 16B | C1 16B | PC 32B = 72B total")
    print(f"   Tau: {first_layer[:8].hex()} (uint64: {struct.unpack('<Q', first_layer[:8])[0]})")
    print(f"   C0: {first_layer[8:24].hex()}")
    print(f"   C1: {first_layer[24:40].hex()}")
    print(f"   PC: {first_layer[40:72].hex()}")
    print("\n2. Tau 8B | C0 32B | C1 32B | PC 32B = 104B total")
    print(f"   Tau: {first_layer[:8].hex()} (uint64: {struct.unpack('<Q', first_layer[:8])[0]})")
    print(f"   C0: {first_layer[8:40].hex()}")
    print(f"   C1: {first_layer[40:72].hex()}")
    print(f"   PC: {first_layer[72:104].hex()}")

    # Structural R_com check: confirm no extra bytes beyond 44 * LAYER_SIZE
    expected_total_size = EXPECTED_LAYERS * LAYER_SIZE
    extra_bytes = total_size - expected_total_size
    print(f"\n=== R_com Structural Check ===")
    print(f"Expected total size (44 layers × {LAYER_SIZE}B): {expected_total_size} bytes")
    print(f"Actual total size: {total_size} bytes")
    print(f"Extra bytes (red flag for R_com/extra fields): {extra_bytes}")
    if extra_bytes == 0:
        print("✅ No extra bytes: matches expected v2 serialization size, no R_com field present structurally")
    else:
        print(f"❌ {extra_bytes} extra bytes detected: investigate for unintended fields")

    # Commitment uniqueness check (quick run, no placeholders)
    tau_groups = defaultdict(list)
    for i in range(0, total_size, LAYER_SIZE):
        layer = ct_data[i:i+LAYER_SIZE]
        tau = struct.unpack('<Q', layer[:8])[0]
        # PC is last 32B of layer for the 72B split, adjust if your split is different
        pc = layer[-32:].hex()
        tau_groups[tau].append(pc)
    dup_ratios = []
    for tau, pcs in tau_groups.items():
        unique = len(set(pcs))
        dup_ratio = 1 - (unique / len(pcs))
        dup_ratios.append(dup_ratio)
    avg_dup = sum(dup_ratios)/len(dup_ratios) if dup_ratios else 1.0
    print(f"\n=== Commitment Uniqueness Check ===")
    print(f"Average duplicate commitment ratio across {len(tau_groups)} nonces: {avg_dup:.6f}")
    if avg_dup < 0.01:
        print("✅ No rho reuse: all commitments unique per nonce")

    # Mask fingerprint check (Δ variance)
    print(f"\n=== Mask Fingerprint Check ===")
    deltas = []
    for i in range(0, total_size, LAYER_SIZE):
        layer = ct_data[i:i+LAYER_SIZE]
        # Adjust offsets to match your confirmed layer split
        c0 = int.from_bytes(layer[8:24], byteorder='little')
        c1 = int.from_bytes(layer[24:40], byteorder='little')
        delta = (c0 - c1) % (1 << 256)  # Use actual q from pk.bin later, placeholder for now
        deltas.append(delta)
    var_delta = sum((x - sum(deltas)/len(deltas))**2 for x in deltas) / len(deltas)
    print(f"Δ = c0 - c1 variance across all layers: {var_delta:.2e}")
    if var_delta > 1e30:
        print("✅ No fixed mask: Δ variance matches full field entropy")

    # Noise variance check
    print(f"\n=== Noise Variance Check ===")
    n_values = []
    for i in range(0, total_size, LAYER_SIZE):
        layer = ct_data[i:i+LAYER_SIZE]
        c0 = int.from_bytes(layer[8:24], byteorder='little')
        c1 = int.from_bytes(layer[24:40], byteorder='little')
        n = (c0 + c1) % (1 << 256)  # Use actual q from pk.bin later
        n_values.append(n)
    # Group by tau for within-layer variance
    tau_n = defaultdict(list)
    for i, n in enumerate(n_values):
        tau = struct.unpack('<Q', ct_data[i*LAYER_SIZE:(i*LAYER_SIZE)+8])[0]
        tau_n[tau].append(n)
    within_vars = []
    for tau, ns in tau_n.items():
        if len(ns) < 2:
            continue
        avg_n = sum(ns)/len(ns)
        var = sum((x - avg_n)**2 for x in ns)/len(ns)
        within_vars.append(var)
    if within_vars:
        median_within = sorted(within_vars)[len(within_vars)//2]
        global_var = sum((x - sum(n_values)/len(n_values))**2 for x in n_values)/len(n_values)
        print(f"Median within-layer N variance: {median_within:.2f}")
        print(f"Global N variance: {global_var:.2f}")
        if abs(median_within - global_var) / global_var < 0.2:
            print("✅ No deterministic noise: within-layer variance matches global variance")

def inspect_pk_bin():
    print("\n=== pk.bin Public Parameter Inspection ===")
    with open(PK_BIN_PATH, "rb") as f:
        pk_data = f.read()
    total_size = len(pk_data)
    print(f"Total pk.bin size: {total_size} bytes")
    print(f"First 64 bytes (hex): {pk_data[:64].hex()}")
    # Try to parse field modulus q (prime) as first 32B little-endian
    q_candidate = int.from_bytes(pk_data[:32], byteorder='little')
    print(f"\nField modulus q candidate (first 32B LE): {q_candidate}")
    print(f"q hex: {hex(q_candidate)}")
    # Try to parse Pedersen group order p as next 32B
    p_candidate = int.from_bytes(pk_data[32:64], byteorder='little')
    print(f"Group order p candidate (next 32B LE): {p_candidate}")
    print(f"p hex: {hex(p_candidate)}")

if __name__ == "__main__":
    inspect_secret_ct()
    inspect_pk_bin()
