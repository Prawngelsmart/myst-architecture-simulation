# from .ic import MystProcessingIC
# from tinyec.ec import Point

# def _run_protocol_step(host_id: str, quorum: list, method_name: str, *args):
#     """Generic helper to simulate broadcasting a request and gathering results."""
#     print(f"\n[Controller] Broadcasting '{method_name}' request from '{host_id}' to quorum.")
#     responses = []
#     for ic in quorum:
#         if ic.is_authorized(host_id):
#             method_to_call = getattr(ic, method_name)
#             response = method_to_call(*args)
#             responses.append(response)
#         else:
#             # If any IC denies auth, we can't get a full set of shares.
#             # The host will receive a list containing `None`.
#             responses.append(None)
#     return responses

# def broadcast_and_gather_decryption_shares(host_id: str, c1_point: Point, quorum: list) -> list:
#     return _run_protocol_step(host_id, quorum, "distributed_decryption_share", c1_point)

# def broadcast_and_gather_rng_shares(host_id: str, quorum: list) -> list:
#     return _run_protocol_step(host_id, quorum, "get_randomness_share")

# def broadcast_and_gather_caching_shares(host_id: str, index_j: int, quorum: list) -> list:
#     return _run_protocol_step(host_id, quorum, "get_caching_share", index_j)
    
# def broadcast_and_gather_signing_shares(host_id: str, msg_hash: bytes, index_j: int, R_j: Point, quorum: list) -> list:
#     return _run_protocol_step(host_id, quorum, "get_signing_share", msg_hash, index_j, R_j)


# def run_dkpg_simulation(quorum: list) -> tuple:
#     """Simulates the full Distributed Key Pair Generation protocol (Figure 2)."""
#     quorum_size = len(quorum)
#     print(f"\n--- 🚀 Starting DKPG Simulation with a Quorum of {quorum_size} ICs ---\n")
    
#     print("--- Phase 1: Triplet Generation ---")
#     for ic in quorum: ic.generate_triplet()
    
#     print("\n--- Phase 2: Commitment Exchange ---")
#     all_commitments = {ic.ic_id: ic.get_commitment() for ic in quorum}
#     for r_ic in quorum:
#         for s_id, cmt in all_commitments.items():
#             if r_ic.ic_id != s_id: r_ic.received_commitments[s_id] = cmt
#     print("All ICs have exchanged commitments.")

#     print("\n--- Phase 3: Public Share Exchange ---")
#     all_public_shares = {ic.ic_id: ic.get_public_share() for ic in quorum}
#     for r_ic in quorum:
#         for s_id, share in all_public_shares.items():
#             if r_ic.ic_id != s_id: r_ic.received_public_shares[s_id] = share
#     print("All ICs have exchanged public shares.")

#     print("\n--- Phase 4: Verification & Aggregation ---")
#     aggregated_keys = []
#     for ic in quorum:
#         if not ic.verify_commitments():
#             print("\n--- 🛑 DKPG FAILED: Commitment Mismatch Detected by an honest IC! ---")
#             return None, None
#         aggregated_keys.append(ic.aggregate_public_shares())
    
#     final_key = aggregated_keys[0]
#     if not all(key == final_key for key in aggregated_keys):
#         print("\n--- 🛑 DKPG FAILED: Aggregated keys do not match! ---")
#         return None, None

#     print("\n--- ✅ DKPG Protocol Completed Successfully! ---")
#     return quorum, final_key
# --- New PQC Protocol Functions ---

import os
from tinyec.ec import Point

# --- New PQC Imports ---
import oqs
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

# --- New PQC Protocol Functions ---

def run_pqc_dkpg_simulation(quorum: list) -> dict:
    """
    Simulates the PQC "DKPG" (Key Generation).
    Each IC generates its own PQC key pair and shares the public key.
    Returns a dictionary of all public keys {ic_id: public_key}.
    """
    print(f"\n--- 🚀 [Protocol] Starting PQC Key Generation with {len(quorum)} ICs ---\n")
    
    all_public_keys = {}
    for ic in quorum:
        ic.pqc_generate_keypair()
        all_public_keys[ic.ic_id] = ic.get_pqc_public_key()

    print("\n--- ✅ [Protocol] PQC Key Generation Completed Successfully! ---")
    return all_public_keys


def run_pqc_distribute_secret(host: "Host", shares: list, quorum: list) -> bool:
    """
    Runs the Host-to-Quorum PQC Hybrid Encryption Protocol.
    'host: "Host"' uses a string for the type hint to avoid circular import.
    'shares' is a list of secret shares (e.g., from XORing)
    'quorum' is the list of IC objects
    """
    print(f"\n--- 🚀 [Protocol] Distributing {len(shares)} PQC shares to quorum... ---")
    
    if len(shares) != len(quorum):
        print("[Controller] ❌ ERROR: Share count mismatch.")
        return False
        
    # Loop through each IC and its corresponding share
    for i in range(len(quorum)):
        ic = quorum[i]
        share_to_send = shares[i]
        
        print(f"[Controller] Processing share for {ic.ic_id}...")
        
        # 1. Get the target IC's public key
        ic_pub_key = host.quorum_pqc_public_keys[ic.ic_id]
        
        # 2. Create a KEM object (as "Alice" the sender)
        encap_kem = oqs.KeyEncapsulation("Kyber512")
        
        # 3. Encapsulate a new session key for this IC
        #    kyber_ct = "locked box" 📦
        #    k_session = "key for the inner box" 🔑
        kyber_ct, k_session = encap_kem.encap_secret(ic_pub_key)
        
        # 4. Encrypt the *actual share* using this session key (Hybrid Encryption)
        iv = os.urandom(16)
        cipher_aes = AES.new(k_session, AES.MODE_CBC, iv)
        padded_share = pad(share_to_send, AES.block_size)
        aes_encrypted_share = cipher_aes.encrypt(padded_share)
        
        # Prepend the IV to the ciphertext so the IC can decrypt it
        aes_payload = iv + aes_encrypted_share
        
        # 5. "Send" the payload (Kyber CT + AES payload) to the IC
        if not ic.pqc_store_share(kyber_ct, aes_payload):
            print(f"[Controller] ❌ FAILED to send share to {ic.ic_id}.")
            return False

    print(f"\n--- ✅ [Protocol] Successfully distributed all PQC secret shares. ---")
    return True


# --- Original ElGamal Protocol Functions (unchanged) ---

def _run_protocol_step(host_id: str, quorum: list, method_name: str, *args):
    print(f"\n[Controller] Broadcasting '{method_name}' request from '{host_id}' to quorum.")
    responses = []
    for ic in quorum:
        if ic.is_authorized(host_id):
            method_to_call = getattr(ic, method_name)
            response = method_to_call(*args)
            responses.append(response)
        else:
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
    quorum_size = len(quorum)
    print(f"\n--- 🚀 [Protocol] Starting ELGAMAL DKPG with {quorum_size} ICs ---\n")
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
            print("\n--- 🛑 ELGAMAL DKPG FAILED: Commitment Mismatch! ---")
            return None, None
        aggregated_keys.append(ic.aggregate_public_shares())
    final_key = aggregated_keys[0]
    if not all(key == final_key for key in aggregated_keys):
        print("\n--- 🛑 ELGAMAL DKPG FAILED: Aggregated keys do not match! ---")
        return None, None
    print("\n--- ✅ [Protocol] ELGAMAL DKPG Completed Successfully! ---")
    return quorum, final_key