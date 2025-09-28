from .ic import MystProcessingIC
from .host import Host

def run_dkpg_simulation(quorum_size: int) -> tuple:
    """
    Simulates the full Distributed Key Pair Generation protocol (Figure 2).
    
    Returns:
        A tuple containing the list of ICs and the final aggregated public key.
    """
    print(f"\n--- 🚀 Starting DKPG Simulation with a Quorum of {quorum_size} ICs ---\n")
    quorum = [MystProcessingIC(f"IC_{i+1}") for i in range(quorum_size)]
    
    # Triplet Generation
    for ic in quorum: ic.generate_triplet()
    
    # Commitment Exchange
    all_commitments = {ic.ic_id: ic.get_commitment() for ic in quorum}
    for r_ic in quorum:
        for s_id, cmt in all_commitments.items():
            if r_ic.ic_id != s_id: r_ic.received_commitments[s_id] = cmt

    # Share Exchange
    all_public_shares = {ic.ic_id: ic.get_public_share() for ic in quorum}
    for r_ic in quorum:
        for s_id, share in all_public_shares.items():
            if r_ic.ic_id != s_id: r_ic.received_public_shares[s_id] = share
    
    # Verification and Aggregation
    aggregated_keys = []
    for ic in quorum:
        if not ic.verify_commitments():
            print("\n--- 🛑 DKPG Failed: Commitment Mismatch Detected! ---")
            return None, None
        aggregated_keys.append(ic.aggregate_public_shares())
    
    # Final check to ensure all ICs computed the same key
    final_key = aggregated_keys[0]
    assert all(key == final_key for key in aggregated_keys), "Mismatch in final keys!"

    print("\n--- ✅ DKPG Protocol Completed Successfully! ---")
    return quorum, final_key

def run_decryption_simulation(quorum_size: int, message: bytes):
    """
    Simulates the full distributed decryption protocol (Figure 3).
    """
    print(f"\n--- 🚀 Starting Decryption Simulation for message: '{message.decode()}' ---\n")
    
    # 1. First, run DKPG to establish shared keys.
    quorum, aggregated_public_key = run_dkpg_simulation(quorum_size)
    if not quorum: return

    # 2. Initialize the Host with the resulting public key.
    host = Host(aggregated_public_key)

    # 3. Host encrypts the message.
    c1, c2 = host.encrypt(message)
    
    # 4. ICs compute their decryption shares.
    print("\n--- ICs are computing their decryption shares ---")
    decryption_shares = [ic.distributed_decryption_share(c1) for ic in quorum]
    
    # 5. Host aggregates the shares to get the plaintext.
    print("\n--- Host is aggregating decryption shares ---")
    recovered_point = host.aggregate_decryption(c2, decryption_shares)
    
    # 6. Final Verification
    print("\n--- Final Verification ---")
    if recovered_point == host.message_point_M:
        print("✅ SUCCESS: Decrypted message point matches the original.")
    else:
        print("❌ FAILURE: Decrypted message point does not match the original.")
    print("------------------------------------------------------------")