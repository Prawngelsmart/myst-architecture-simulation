from .ic import MystProcessingIC
from tinyec.ec import Point

def _run_protocol_step(host_id: str, quorum: list, method_name: str, *args):
    """Generic helper to simulate broadcasting a request and gathering results."""
    print(f"\n[Controller] Broadcasting '{method_name}' request from '{host_id}' to quorum.")
    responses = []
    for ic in quorum:
        if ic.is_authorized(host_id):
            method_to_call = getattr(ic, method_name)
            response = method_to_call(*args)
            responses.append(response)
        else:
            # If any IC denies auth, we can't get a full set of shares.
            # The host will receive a list containing `None`.
            responses.append(None)
    return responses

def broadcast_and_gather_decryption_shares(host_id: str, c1_point: Point, quorum: list) -> list:
    return _run_protocol_step(host_id, quorum, "distributed_decryption_share", c1_point)

def broadcast_and_gather_rng_shares(host_id: str, quorum: list) -> list:
    return _run_protocol_step(host_id, quorum, "get_randomness_share")

def broadcast_and_gather_caching_shares(host_id: str, index_j: int, quorum: list) -> list:
    return _run_protocol_step(host_id, quorum, "get_caching_share", index_j)
    
def broadcast_and_gather_signing_shares(host_id: str, msg_hash: bytes, index_j: int, R_j: Point, quorum: list) -> list:
    return _run_protocol_step(host_id, quorum, "get_signing_share", msg_hash, index_j, R_j)


def run_dkpg_simulation(quorum: list) -> tuple:
    """Simulates the full Distributed Key Pair Generation protocol (Figure 2)."""
    quorum_size = len(quorum)
    print(f"\n--- 🚀 Starting DKPG Simulation with a Quorum of {quorum_size} ICs ---\n")
    
    print("--- Phase 1: Triplet Generation ---")
    for ic in quorum: ic.generate_triplet()
    
    print("\n--- Phase 2: Commitment Exchange ---")
    all_commitments = {ic.ic_id: ic.get_commitment() for ic in quorum}
    for r_ic in quorum:
        for s_id, cmt in all_commitments.items():
            if r_ic.ic_id != s_id: r_ic.received_commitments[s_id] = cmt
    print("All ICs have exchanged commitments.")

    print("\n--- Phase 3: Public Share Exchange ---")
    all_public_shares = {ic.ic_id: ic.get_public_share() for ic in quorum}
    for r_ic in quorum:
        for s_id, share in all_public_shares.items():
            if r_ic.ic_id != s_id: r_ic.received_public_shares[s_id] = share
    print("All ICs have exchanged public shares.")

    print("\n--- Phase 4: Verification & Aggregation ---")
    aggregated_keys = []
    for ic in quorum:
        if not ic.verify_commitments():
            print("\n--- 🛑 DKPG FAILED: Commitment Mismatch Detected by an honest IC! ---")
            return None, None
        aggregated_keys.append(ic.aggregate_public_shares())
    
    final_key = aggregated_keys[0]
    if not all(key == final_key for key in aggregated_keys):
        print("\n--- 🛑 DKPG FAILED: Aggregated keys do not match! ---")
        return None, None

    print("\n--- ✅ DKPG Protocol Completed Successfully! ---")
    return quorum, final_key